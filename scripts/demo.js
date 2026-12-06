import assert from 'node:assert/strict';
import { copyFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { requestGateway, listenLocally, closeServer } from '../samples/client.js';
import { ROUTE_EPOCH, SHIPMENT, syntheticRoute } from '../samples/route.js';
import { createGateway } from '../src/gateway.js';
import { gatewayServer } from '../src/local/http.js';
import { statementDigest } from '../src/wire/envelope.js';
import { readRegistry } from '../src/wire/registry.js';

const fixtures = syntheticRoute();
const folder = await mkdtemp(join(tmpdir(), 'coldchain-demo-'));
const clock = () => ROUTE_EPOCH + 400_000;
const shipmentPath = '/v1/shipments/' + SHIPMENT;
const servers = [];
const gateways = [];

async function serve(database, receiptKey) {
  const gateway = createGateway({ config: fixtures.config, database, clock, receiptKey });
  const server = gatewayServer(gateway);
  gateways.push(gateway);
  servers.push(server);
  return requestGateway(await listenLocally(server));
}

async function post(api, path, data, expected, auth) {
  const response = await api(path, { method: 'POST', data, auth });
  assert.equal(response.status, expected, JSON.stringify(response.body));
  return response.body;
}

try {
  const database = join(folder, 'ledger.sqlite');
  const api = await serve(database, fixtures.receiptKey);
  const firstDesk = fixtures.auth['origin-desk'];
  const arrivalDesk = fixtures.auth['arrival-desk'];
  const requestId = 'dispatch_01';
  const issue = { requestId, ttlMs: 60_000 };
  const legs = fixtures.config.shipments[0].legs;
  const blocked = await post(api, shipmentPath + '/permits', issue, 409, firstDesk);
  assert.equal(blocked.error, 'shipment_on_hold');
  assert.deepEqual(blocked.blockers.map(({ reasons }) => reasons), [['awaiting_seal'], ['awaiting_seal']]);

  for (const leg of legs) {
    const { samples, seal } = fixtures.messages(leg);
    await post(api, '/v1/messages', seal, 201);
    await post(api, '/v1/messages', samples[2], 201);
    const pending = await api(shipmentPath, { auth: firstDesk });
    const evidence = pending.body.legs.find(({ legId }) => legId === leg.id).evidence;
    assert.deepEqual(evidence.missing, [{ from: 0, through: 1 }]);
    await post(api, '/v1/messages', samples[0], 201);
    await post(api, '/v1/messages', samples[1], 201);
    const retry = await post(api, '/v1/messages', samples[2], 200);
    assert.equal(retry.disposition, 'duplicate');
    await post(api, shipmentPath + '/legs/' + leg.id + '/review', {
      requestId: 'witness_' + leg.id,
      sealDigest: statementDigest(seal.statement),
      decision: 'approve',
      note: '',
    }, 201, fixtures.auth[leg.to + '-desk']);
  }

  const issued = await post(api, shipmentPath + '/permits', issue, 201, firstDesk);
  const { permit } = issued;
  assert.equal(issued.receipt.statement.kind, 'permit');
  const permitPath = shipmentPath + '/permits/' + permit.id;
  const proof = await api(permitPath, { auth: arrivalDesk });
  assert.equal(proof.status, 200);
  assert.equal(proof.body.proof.digest, permit.proofDigest);
  assert.deepEqual(proof.body.receipts.permit, issued.receipt);

  // The standby restores a backup taken right after the permit was issued.
  gateways[0].checkpoint();
  const standbyDatabase = join(folder, 'standby.sqlite');
  copyFileSync(database, standbyDatabase);

  const redeemed = await post(api, permitPath + '/redeem', { requestId: 'receive_01' }, 201, arrivalDesk);
  assert.equal(redeemed.permit.status, 'redeemed');
  assert.equal(redeemed.redemption.site, 'arrival');
  assert.equal(redeemed.receipt.statement.kind, 'redemption');

  const signedDispute = fixtures.sample(legs[1], 1, 75_000, { temperature: 12_800 });
  await post(api, '/v1/messages', signedDispute, 202);
  const current = await api(shipmentPath, { auth: arrivalDesk });
  assert.equal(current.body.operationalState, 'released');
  assert.equal(current.body.releaseDisputed, true);
  const second = await post(api, shipmentPath + '/permits', { ...issue, requestId: 'dispatch_02' }, 409, firstDesk);
  assert.equal(second.error, 'shipment_released');

  // Takeover: the duty desk records the authority certificate on the standby,
  // then the destination presents its redemption receipt from the old node.
  const standby = await serve(standbyDatabase, fixtures.standbyKey);
  const fingerprint = readRegistry(fixtures.config).fingerprint;
  const certificate = fixtures.takeoverCertificate(fingerprint, 2, clock(), fixtures.standbyPublicKey);
  const granted = await post(standby, '/v1/takeover', { certificate }, 201, fixtures.auth['duty-desk']);
  assert.equal(granted.generation, 2);
  const paused = await standby(shipmentPath, { auth: fixtures.auth['duty-desk'] });
  assert.equal(paused.body.recovery.state, 'paused');
  assert.equal(paused.body.recovery.pauses[0].code, 'permit_uncertain');
  const presented = await post(standby, shipmentPath + '/recovery', { receipts: [redeemed.receipt] }, 201, fixtures.auth['duty-desk']);
  assert.equal(presented.results[0].disposition, 'adopted');
  const recovered = await standby(shipmentPath, { auth: fixtures.auth['duty-desk'] });
  assert.equal(recovered.body.operationalState, 'released');
  assert.equal(recovered.body.releasedPermitId, permit.id);
  assert.equal(recovered.body.recovery.state, 'normal');

  console.log(JSON.stringify({
    incompleteRelease: blocked.error,
    originalRelease: redeemed.permit.status,
    proofDigest: permit.proofDigest,
    disputeRecorded: current.body.releaseDisputed,
    secondIssue: second.error,
    takeoverGeneration: granted.generation,
    recoveredHandover: presented.results[0].disposition,
  }, null, 2));
} finally {
  for (const server of servers) {
    if (server.listening) await closeServer(server);
  }
  for (const gateway of gateways) gateway.close();
  await rm(folder, { recursive: true, force: true });
}
