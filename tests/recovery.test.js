import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPublicKey, verify } from 'node:crypto';
import { copyFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { closeServer, listenLocally, requestGateway } from '../samples/client.js';
import { ROUTE_EPOCH, SHIPMENT } from '../samples/route.js';
import { createGateway } from '../src/gateway.js';
import { gatewayServer } from '../src/local/http.js';
import { SCHEMA_V1 } from '../src/local/schema.js';
import { statementDigest } from '../src/wire/envelope.js';
import { receiptSigningBytes, receiptStatement } from '../src/wire/receipt.js';
import { complete, hasProblem, ready, setup, witness } from './support.js';

function publicKey(base64url) {
  return createPublicKey({ key: Buffer.from(base64url, 'base64url'), format: 'der', type: 'spki' });
}

function receiptVerify(receipt, base64url) {
  return verify(null, receiptSigningBytes(receipt.statement), publicKey(base64url), Buffer.from(receipt.signature, 'base64url'));
}

function takeover(ctx, gateway, at) {
  return gateway.takeover(ctx.auth['duty-desk'], { certificate: ctx.takeoverCertificate(2, at ?? ctx.clock()) });
}

function present(gateway, ctx, receipts, shipment = SHIPMENT) {
  return gateway.presentReceipts(ctx.auth['duty-desk'], shipment, { receipts });
}

test('every normal step issues a retainable gateway-signed receipt', (t) => {
  const ctx = setup(t);
  const { samples, seal } = ctx.messages(ctx.west);
  const accepted = ctx.gateway.ingest(seal);
  assert.equal(accepted.receipt.statement.kind, 'intake');
  assert.equal(accepted.receipt.statement.category, 'canonical');
  assert.equal(accepted.receipt.statement.declaredCount, 3);
  assert.equal(accepted.receipt.statement.generation, 1);
  assert.ok(receiptVerify(accepted.receipt, ctx.receiptPublicKey));
  for (const sample of samples) ctx.gateway.ingest(sample);
  const reviewed = witness(ctx, ctx.west, seal);
  assert.equal(reviewed.receipt.statement.kind, 'review');
  assert.ok(receiptVerify(reviewed.receipt, ctx.receiptPublicKey));
  witness(ctx, ctx.east, complete(ctx, ctx.east));
  const issued = ctx.issue();
  assert.equal(issued.receipt.statement.kind, 'permit');
  assert.equal(issued.receipt.statement.proofDigest, issued.permit.proofDigest);
  assert.ok(receiptVerify(issued.receipt, ctx.receiptPublicKey));
  const replayed = ctx.issue();
  assert.deepEqual(replayed.receipt, issued.receipt);
  const redeemed = ctx.redeem(issued.permit.id);
  assert.equal(redeemed.receipt.statement.kind, 'redemption');
  assert.ok(receiptVerify(redeemed.receipt, ctx.receiptPublicKey));
  const proof = ctx.gateway.proof(ctx.auth['arrival-desk'], SHIPMENT, issued.permit.id);
  assert.deepEqual(proof.receipts.permit, issued.receipt);
  assert.deepEqual(proof.receipts.redemption, redeemed.receipt);
  assert.deepEqual(ctx.redeem(issued.permit.id).receipt, redeemed.receipt);
});

test('takeover requires an authorized certificate and arms the standby key', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const { permit } = ctx.issue();
  const standby = ctx.failover();
  assert.throws(() => standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, permit.id, { requestId: 'early' }),
    hasProblem('receipt_key_mismatch', 503));
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).latestPermit.status, 'active');
  const certificate = ctx.takeoverCertificate(2, ctx.clock());
  assert.throws(() => standby.takeover(ctx.auth['origin-desk'], { certificate }),
    hasProblem('operator_scope_denied', 403));
  const forged = ctx.takeoverCertificate(2, ctx.clock());
  forged.statement = { ...forged.statement, authorizedAt: forged.statement.authorizedAt + 1 };
  assert.throws(() => standby.takeover(ctx.auth['duty-desk'], { certificate: forged }),
    hasProblem('unverified_takeover', 401));
  const skipped = ctx.takeoverCertificate(3, ctx.clock());
  assert.throws(() => standby.takeover(ctx.auth['duty-desk'], { certificate: skipped }),
    hasProblem('takeover_generation_gap', 409));
  const granted = takeover(ctx, standby);
  assert.equal(granted.replayed, false);
  assert.equal(granted.generation, 2);
  assert.deepEqual(takeover(ctx, standby), { ...granted, replayed: true });
  const rival = ctx.takeoverCertificate(2, ctx.clock() + 1);
  assert.throws(() => standby.takeover(ctx.auth['duty-desk'], { certificate: rival }),
    hasProblem('takeover_conflict', 409));
  const chain = standby.takeoverChain(ctx.auth['arrival-desk']);
  assert.equal(chain.generation, 2);
  assert.equal(chain.takeovers.length, 1);
  assert.equal(chain.takeovers[0].receiptPublicKey, ctx.standbyPublicKey);
  const redeemed = standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, permit.id, { requestId: 'after' });
  assert.equal(redeemed.receipt.statement.generation, 2);
  assert.ok(receiptVerify(redeemed.receipt, ctx.standbyPublicKey));
});

test('credentials signed by the old generation after the takeover are not adoptable', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const first = ctx.issue('first', 2_000);
  const standby = ctx.failover();
  ctx.advance(3_000);
  const authorizedAt = ctx.clock();
  takeover(ctx, standby, authorizedAt);
  ctx.advance(1_000);
  const second = ctx.issue('second');
  assert.equal(second.receipt.statement.generation, 1);
  assert.throws(() => present(standby, ctx, [second.receipt]), hasProblem('superseded_generation', 409));
  const redeemed = ctx.redeem(second.permit.id);
  assert.throws(() => present(standby, ctx, [redeemed.receipt]), hasProblem('superseded_generation', 409));
  const adopted = present(standby, ctx, [first.receipt]);
  assert.equal(adopted.results[0].disposition, 'confirmed');
  const recovery = standby.status(ctx.auth['origin-desk'], SHIPMENT).recovery;
  assert.equal(recovery.state, 'paused');
  assert.deepEqual(recovery.pauses.map((pause) => pause.code), ['permit_uncertain']);
});

test('a verifiable old redemption receipt counts as the handover that already happened', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const { permit } = ctx.issue();
  const standby = ctx.failover();
  const redeemed = ctx.redeem(permit.id);
  takeover(ctx, standby);
  assert.throws(() => standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'again', ttlMs: 6_000 }),
    hasProblem('shipment_recovery_paused', 409));
  const paused = standby.status(ctx.auth['origin-desk'], SHIPMENT).recovery;
  assert.equal(paused.state, 'paused');
  assert.deepEqual(paused.pauses.map((pause) => pause.code), ['permit_uncertain']);
  const presented = present(standby, ctx, [redeemed.receipt]);
  assert.equal(presented.results[0].disposition, 'adopted');
  const status = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  assert.equal(status.operationalState, 'released');
  assert.equal(status.releasedPermitId, permit.id);
  assert.equal(status.recovery.state, 'normal');
  assert.equal(present(standby, ctx, [redeemed.receipt]).results[0].disposition, 'confirmed');
  const proof = standby.proof(ctx.auth['arrival-desk'], SHIPMENT, permit.id);
  assert.equal(proof.permit.status, 'redeemed');
  assert.equal(proof.redemption.redeemedAt, redeemed.redemption.redeemedAt);
  assert.throws(() => standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'again', ttlMs: 6_000 }),
    hasProblem('shipment_released', 409));
});

test('an unconsumed old permit can still be redeemed on the standby', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const first = ctx.issue('first', 60_000);
  const standby = ctx.failover();
  takeover(ctx, standby);
  const presented = present(standby, ctx, [first.receipt]);
  assert.equal(presented.results[0].disposition, 'confirmed');
  const redeemed = standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, first.permit.id, { requestId: 'standby_redeem' });
  assert.equal(redeemed.permit.status, 'redeemed');
  assert.equal(redeemed.receipt.statement.generation, 2);
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).operationalState, 'released');
});

test('a permit issued in the backup gap is adopted from its portable credential', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const standby = ctx.failover();
  const issued = ctx.issue('gap_issue', 60_000);
  takeover(ctx, standby);
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).latestPermit, null);
  const presented = present(standby, ctx, [issued.receipt]);
  assert.equal(presented.results[0].disposition, 'adopted');
  assert.throws(() => standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'second', ttlMs: 6_000 }),
    hasProblem('shipment_recovery_paused', 409));
  const redeemed = standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, issued.permit.id, { requestId: 'gap_redeem' });
  assert.equal(redeemed.permit.status, 'redeemed');
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).operationalState, 'released');
});

test('a permit issued and redeemed in the gap is adopted as a completed handover', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const standby = ctx.failover();
  const issued = ctx.issue('gap_issue', 60_000);
  const redeemed = ctx.redeem(issued.permit.id);
  takeover(ctx, standby);
  const presented = present(standby, ctx, [redeemed.receipt, issued.receipt]);
  const byKind = Object.fromEntries(presented.results.map((result) => [result.kind, result.disposition]));
  assert.deepEqual(byKind, { permit: 'adopted', redemption: 'adopted' });
  const status = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  assert.equal(status.operationalState, 'released');
  assert.equal(status.releasedPermitId, issued.permit.id);
  assert.equal(present(standby, ctx, [redeemed.receipt]).results[0].disposition, 'confirmed');
});

test('an old permit that provably expired before the backup does not block reissue', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const first = ctx.issue('first', 1_000);
  ctx.advance(2_000);
  assert.throws(() => ctx.redeem(first.permit.id), hasProblem('permit_unavailable', 409, { status: 'expired' }));
  const standby = ctx.failover();
  takeover(ctx, standby);
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).recovery.state, 'normal');
  const second = standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'second', ttlMs: 6_000 });
  assert.equal(second.permit.status, 'active');
  assert.equal(second.receipt.statement.generation, 2);
});

test('intake receipts prove progress without restoring content, and originals restore later', (t) => {
  const ctx = setup(t);
  witness(ctx, ctx.west, complete(ctx, ctx.west));
  const east = ctx.messages(ctx.east);
  const standby = ctx.failover();
  const eastReceipts = [];
  for (const envelope of [east.seal, ...east.samples.toReversed()]) {
    eastReceipts.push(ctx.gateway.ingest(envelope).receipt);
    ctx.advance(1);
  }
  const review = witness(ctx, ctx.east, east.seal);
  takeover(ctx, standby);
  const before = standby.status(ctx.auth['origin-desk'], SHIPMENT).legs[1];
  assert.deepEqual(before.reasons, ['awaiting_seal']);
  assert.equal(before.evidence.sealDigest, null);
  const presented = present(standby, ctx, [...eastReceipts, review.receipt]);
  assert.ok(presented.results.every((result) => result.disposition === 'adopted'));
  const marked = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  const leg = marked.legs[1];
  assert.deepEqual(leg.reasons, ['evidence_unrestored']);
  assert.equal(leg.evidence.sealDigest, statementDigest(east.seal.statement));
  assert.equal(leg.evidence.declaredCount, 3);
  assert.deepEqual(leg.evidence.missing, [{ from: 0, through: 2 }]);
  assert.equal(leg.evidence.unrestored.length, 4);
  assert.equal(leg.review.sealDigest, statementDigest(east.seal.statement));
  assert.equal(marked.recovery.state, 'paused');
  assert.deepEqual(marked.recovery.pauses.map((pause) => pause.code), ['evidence_unrestored']);
  assert.throws(() => standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'early', ttlMs: 6_000 }),
    hasProblem('shipment_on_hold', 409, { blockers: [{ legId: 'east', reasons: ['evidence_unrestored'] }] }));
  for (const envelope of [east.seal, ...east.samples]) {
    const restored = standby.ingest(envelope);
    assert.equal(restored.disposition, 'accepted');
    assert.equal(restored.restored, true);
  }
  const page = standby.canonical(ctx.auth['arrival-desk'], SHIPMENT, 'east', -2, 10);
  const stamps = eastReceipts.map((receipt) => receipt.statement.receivedAt);
  assert.deepEqual(page.evidence.map((row) => row.receivedAt), [stamps[0], stamps[3], stamps[2], stamps[1]]);
  const status = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  assert.equal(status.operationalState, 'eligible');
  assert.equal(status.recovery.state, 'normal');
  const issued = standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'recovered_issue', ttlMs: 6_000 });
  assert.equal(issued.receipt.statement.generation, 2);
  assert.equal(standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, issued.permit.id, { requestId: 'r' }).permit.status, 'redeemed');
});

test('a probe is not asked to re-upload what a receipt already confirmed', (t) => {
  const ctx = setup(t);
  const { samples, seal } = ctx.messages(ctx.west);
  const standby = ctx.failover();
  const receipts = [ctx.gateway.ingest(seal).receipt];
  for (const sample of samples) receipts.push(ctx.gateway.ingest(sample).receipt);
  takeover(ctx, standby);
  const presented = present(standby, ctx, receipts);
  assert.ok(presented.results.every((result) => result.disposition === 'adopted'));
  const leg = standby.status(ctx.auth['origin-desk'], SHIPMENT).legs[0];
  assert.deepEqual(leg.reasons, ['evidence_unrestored']);
  assert.equal(leg.evidence.unrestored.length, 4);
  const duplicate = standby.ingest(seal);
  assert.equal(duplicate.disposition, 'accepted');
  assert.equal(duplicate.restored, true);
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).legs[0].evidence.unrestored.length, 3);
});

test('different valid receipts for one slot pause the shipment for investigation', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const standby = ctx.failover();
  takeover(ctx, standby);
  const divergent = ctx.sample(ctx.west, 0, 15_000, { temperature: 13_500 });
  const statement = receiptStatement('intake', {
    generation: 1,
    shipmentId: SHIPMENT,
    legId: 'west',
    slot: 0,
    digest: statementDigest(divergent.statement),
    category: 'canonical',
    code: null,
    declaredCount: null,
    receivedAt: ctx.clock() - 1_000,
  });
  const receipt = { statement, signature: ctx.signReceipt(receiptSigningBytes(statement)) };
  const presented = present(standby, ctx, [receipt]);
  assert.equal(presented.results[0].disposition, 'conflict');
  assert.equal(presented.results[0].code, 'conflicting_receipts');
  const status = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  assert.equal(status.recovery.state, 'paused');
  assert.equal(status.recovery.pauses[0].code, 'receipt_conflict');
  assert.equal(status.recovery.pauses[0].conflictCode, 'conflicting_receipts');
  assert.throws(() => standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'x', ttlMs: 6_000 }),
    hasProblem('shipment_recovery_paused', 409));
  assert.equal(present(standby, ctx, [receipt]).results[0].disposition, 'conflict');
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).recovery.pauses.length, 1);
});

test('an adopted contradiction receipt quarantines the leg and revokes the old permit', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const { permit } = ctx.issue();
  const standby = ctx.failover();
  const contradictory = ctx.sample(ctx.east, 1, 75_000, { temperature: 12_500 });
  const quarantined = ctx.gateway.ingest(contradictory);
  assert.equal(quarantined.disposition, 'quarantined');
  takeover(ctx, standby);
  const presented = present(standby, ctx, [quarantined.receipt]);
  assert.equal(presented.results[0].disposition, 'adopted');
  const status = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  assert.equal(status.latestPermit.status, 'revoked');
  assert.equal(status.legs[1].quarantine.code, 'conflicting_slot');
  assert.equal(standby.ingest(ctx.sample(ctx.east, 3, 145_000)).disposition, 'closed');
  assert.equal(present(standby, ctx, [quarantined.receipt]).results[0].disposition, 'confirmed');
});

test('a permit adopted after its quarantine receipt is recorded as revoked', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const standby = ctx.failover();
  const issued = ctx.issue('gap_issue', 60_000);
  const contradictory = ctx.sample(ctx.east, 1, 75_000, { temperature: 12_500 });
  const quarantined = ctx.gateway.ingest(contradictory);
  assert.equal(quarantined.disposition, 'quarantined');
  assert.equal(ctx.inspect().latestPermit.status, 'revoked');
  takeover(ctx, standby);
  const presented = present(standby, ctx, [issued.receipt, quarantined.receipt]);
  const byKind = Object.fromEntries(presented.results.map((result) => [result.kind, result.disposition]));
  assert.deepEqual(byKind, { intake: 'adopted', permit: 'adopted' });
  const status = standby.status(ctx.auth['origin-desk'], SHIPMENT);
  assert.equal(status.latestPermit.status, 'revoked');
  assert.equal(status.legs[1].quarantine.code, 'conflicting_slot');
  const events = standby.audit(ctx.auth['duty-desk'], SHIPMENT, 0, 100).entries;
  assert.ok(events.some((entry) => entry.event === 'permit_revoked' && entry.facts.permitId === issued.permit.id));
  assert.throws(() => standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, issued.permit.id, { requestId: 'x' }),
    hasProblem('permit_unavailable', 409, { status: 'revoked' }));
});

test('only entangled shipments stay paused after the takeover', (t) => {
  const ctx = setup(t, {
    adjust(config) {
      const second = structuredClone(config.shipments[0]);
      second.id = 'fruit-route-2';
      second.legs = second.legs.map((leg, index) => ({ ...leg, id: 'route2-' + index }));
      config.shipments.push(second);
    },
  });
  ready(ctx);
  for (const leg of ctx.config.shipments[1].legs) {
    const messages = ctx.messages(leg, { shipmentId: 'fruit-route-2' });
    for (const envelope of [messages.seal, ...messages.samples.toReversed()]) {
      assert.equal(ctx.gateway.ingest(envelope).disposition, 'accepted');
    }
    ctx.gateway.review(ctx.auth[leg.to + '-desk'], 'fruit-route-2', leg.id, {
      requestId: 'review_' + leg.id,
      sealDigest: statementDigest(messages.seal.statement),
      decision: 'approve',
      note: '',
    });
  }
  ctx.issue('first', 600_000);
  const standby = ctx.failover();
  takeover(ctx, standby);
  assert.throws(() => standby.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'x', ttlMs: 6_000 }),
    hasProblem('shipment_recovery_paused', 409));
  const resumed = standby.issue(ctx.auth['origin-desk'], 'fruit-route-2', { requestId: 'r2', ttlMs: 6_000 });
  assert.equal(resumed.permit.status, 'active');
  assert.equal(standby.status(ctx.auth['origin-desk'], 'fruit-route-2').recovery.state, 'normal');
});

test('a version 1 backup migrates and joins the recovery flow', (t) => {
  const ctx = setup(t);
  const { samples, seal } = ctx.messages(ctx.west);
  const legacyPath = join(dirname(ctx.database), 'legacy.sqlite');
  const legacy = new DatabaseSync(legacyPath);
  legacy.exec(SCHEMA_V1);
  legacy.prepare('INSERT INTO gateway_registry(slot, fingerprint) VALUES (1, ?)').run(ctx.fingerprint);
  legacy.exec('PRAGMA user_version = 1');
  const at = ROUTE_EPOCH + 300_000;
  for (const envelope of [seal, ...samples]) {
    legacy.prepare(`
      INSERT INTO evidence (shipment, leg, digest, slot, category, received_at, wire)
      VALUES (?, ?, ?, ?, 'canonical', ?, ?)
    `).run(SHIPMENT, 'west', statementDigest(envelope.statement),
      envelope.statement.kind === 'seal' ? -1 : envelope.statement.payload.seq, at, JSON.stringify(envelope));
  }
  legacy.close();
  const migrated = createGateway({ config: ctx.config, database: legacyPath, clock: ctx.clock, receiptKey: ctx.receiptKey });
  t.after(() => migrated.close());
  const replay = migrated.ingest(seal);
  assert.equal(replay.disposition, 'duplicate');
  assert.equal(replay.receipt.statement.kind, 'intake');
  assert.equal(replay.receipt.statement.receivedAt, at);
  migrated.review(ctx.auth['border-desk'], SHIPMENT, 'west', {
    requestId: 'review_west', sealDigest: statementDigest(seal.statement), decision: 'approve', note: '',
  });
  const east = ctx.messages(ctx.east);
  for (const envelope of [east.seal, ...east.samples.toReversed()]) {
    assert.equal(migrated.ingest(envelope).disposition, 'accepted');
  }
  migrated.review(ctx.auth['arrival-desk'], SHIPMENT, 'east', {
    requestId: 'review_east', sealDigest: statementDigest(east.seal.statement), decision: 'approve', note: '',
  });
  const issued = migrated.issue(ctx.auth['origin-desk'], SHIPMENT, { requestId: 'legacy_issue', ttlMs: 60_000 });
  assert.equal(issued.permit.status, 'active');
  migrated.checkpoint();
  const standbyPath = join(dirname(ctx.database), 'legacy-standby.sqlite');
  copyFileSync(legacyPath, standbyPath);
  const standby = createGateway({ config: ctx.config, database: standbyPath, clock: ctx.clock, receiptKey: ctx.standbyKey });
  t.after(() => standby.close());
  standby.takeover(ctx.auth['duty-desk'], { certificate: ctx.takeoverCertificate(2, ctx.clock()) });
  const redeemed = migrated.redeem(ctx.auth['arrival-desk'], SHIPMENT, issued.permit.id, { requestId: 'legacy_redeem' });
  assert.equal(standby.presentReceipts(ctx.auth['duty-desk'], SHIPMENT, { receipts: [redeemed.receipt] }).results[0].disposition, 'adopted');
  assert.equal(standby.status(ctx.auth['origin-desk'], SHIPMENT).operationalState, 'released');
});

test('takeover and recovery endpoints are served over HTTP', async (t) => {
  const ctx = setup(t);
  ready(ctx);
  const issued = ctx.issue();
  const standby = ctx.failover();
  const server = gatewayServer(standby);
  const baseUrl = await listenLocally(server);
  t.after(() => closeServer(server));
  const client = requestGateway(baseUrl);
  const certificate = ctx.takeoverCertificate(2, ctx.clock());
  const denied = await client('/v1/takeover', { method: 'POST', data: { certificate }, auth: ctx.auth['origin-desk'] });
  assert.equal(denied.status, 403);
  const granted = await client('/v1/takeover', { method: 'POST', data: { certificate }, auth: ctx.auth['duty-desk'] });
  assert.equal(granted.status, 201);
  assert.equal(granted.body.generation, 2);
  const chain = await client('/v1/takeover', { auth: ctx.auth['arrival-desk'] });
  assert.equal(chain.body.generation, 2);
  const path = '/v1/shipments/' + SHIPMENT + '/recovery';
  const stranger = await client(path, { method: 'POST', data: { receipts: [issued.receipt] }, auth: ctx.auth['other-desk'] });
  assert.equal(stranger.status, 403);
  const recovered = await client(path, { method: 'POST', data: { receipts: [issued.receipt] }, auth: ctx.auth['duty-desk'] });
  assert.equal(recovered.status, 200);
  assert.equal(recovered.body.results[0].disposition, 'confirmed');
  const redeemed = ctx.redeem(issued.permit.id);
  const adopted = await client(path, { method: 'POST', data: { receipts: [redeemed.receipt] }, auth: ctx.auth['duty-desk'] });
  assert.equal(adopted.status, 201);
  assert.equal(adopted.body.results[0].disposition, 'adopted');
  const status = await client('/v1/shipments/' + SHIPMENT, { auth: ctx.auth['duty-desk'] });
  assert.equal(status.body.operationalState, 'released');
});

test('the offline CLI verifies portable receipts against the registry and takeover chain', (t) => {
  const ctx = setup(t);
  ready(ctx);
  const issued = ctx.issue();
  const parent = dirname(ctx.database);
  const config = join(parent, 'registry.json');
  writeFileSync(config, JSON.stringify(ctx.config));
  const run = (bundle) => {
    const path = join(parent, 'receipt-bundle.json');
    writeFileSync(path, JSON.stringify(bundle));
    return spawnSync(process.execPath, ['src/main.js', '--config', config, '--verify-receipt', path], { encoding: 'utf8' });
  };
  const first = run({ receipt: issued.receipt, takeovers: [] });
  assert.equal(first.status, 0, first.stderr);
  assert.deepEqual(JSON.parse(first.stdout), {
    verified: true, kind: 'permit', generation: 1, shipmentId: SHIPMENT,
  });
  const standby = ctx.failover();
  const certificate = ctx.takeoverCertificate(2, ctx.clock());
  standby.takeover(ctx.auth['duty-desk'], { certificate });
  const redeemed = standby.redeem(ctx.auth['arrival-desk'], SHIPMENT, issued.permit.id, { requestId: 'cli' });
  const second = run({ receipt: redeemed.receipt, takeovers: [certificate] });
  assert.equal(second.status, 0, second.stderr);
  assert.deepEqual(JSON.parse(second.stdout), {
    verified: true, kind: 'redemption', generation: 2, shipmentId: SHIPMENT,
  });
  const broken = run({ receipt: redeemed.receipt, takeovers: [] });
  assert.notEqual(broken.status, 0);
  const tampered = structuredClone(redeemed.receipt);
  tampered.statement = { ...tampered.statement, site: 'origin' };
  assert.notEqual(run({ receipt: tampered, takeovers: [certificate] }).status, 0);
});

test('a gateway refuses to sign receipts with a mismatched or malformed key', (t) => {
  const ctx = setup(t);
  const folder = dirname(ctx.database);
  assert.throws(() => createGateway({
    config: ctx.config, database: join(folder, 'bad.sqlite'), receiptKey: 'not-a-key',
  }), /receipt signing key/);
  const standbyKeyed = createGateway({
    config: ctx.config, database: join(folder, 'other.sqlite'), receiptKey: ctx.standbyKey,
  });
  t.after(() => standbyKeyed.close());
  assert.throws(() => standbyKeyed.ingest(ctx.sample(ctx.west, 0, 15_000)), hasProblem('receipt_key_mismatch', 503));
});
