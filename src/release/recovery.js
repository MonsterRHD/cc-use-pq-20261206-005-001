import { createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { SEAL_SLOT } from '../chain/intake.js';
import { conflict, list, Problem, record, sha256 } from '../wire/fields.js';
import {
  parseReceiptEnvelope, parseTakeoverEnvelope, receiptSigningBytes, receiptStatement, signReceipt,
} from '../wire/receipt.js';
import { readRegistry } from '../wire/registry.js';

export function currentGeneration(ledger, registry) {
  const takeover = ledger.latestTakeover();
  if (!takeover) {
    return {
      generation: 1,
      receiptPublicKey: registry.recovery.receiptPublicKey,
      authorizedAt: null,
      ledgerHighWater: null,
    };
  }
  return {
    generation: takeover.generation,
    receiptPublicKey: takeover.receipt_public_key,
    authorizedAt: takeover.authorized_at,
    ledgerHighWater: takeover.ledger_high_water,
  };
}

function receiptRef(kind, fields) {
  if (kind === 'intake') return fields.digest;
  if (kind === 'review') return fields.legId;
  return fields.permitId;
}

export function createReceiptDesk(registry, ledger, receiptKey) {
  if (typeof receiptKey !== 'string') {
    throw new Error('a base64url PKCS8 Ed25519 receipt signing key is required');
  }
  let privateKey;
  try {
    privateKey = createPrivateKey({ key: Buffer.from(receiptKey, 'base64url'), format: 'der', type: 'pkcs8' });
  } catch {
    throw new Error('the receipt signing key must be a base64url PKCS8 Ed25519 key');
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('the receipt signing key must be Ed25519');
  }
  const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).toString('base64url');
  return {
    publicKey,
    issue(kind, fields) {
      const current = currentGeneration(ledger, registry);
      if (current.receiptPublicKey !== publicKey) {
        throw new Problem(503, 'receipt_key_mismatch',
          'the configured receipt key does not match the current gateway generation');
      }
      const statement = receiptStatement(kind, { ...fields, generation: current.generation });
      const signature = signReceipt(privateKey, statement);
      ledger.saveReceipt(fields.shipmentId, kind, receiptRef(kind, fields),
        fields.legId ?? null, fields.slot ?? null, fields.category ?? null,
        JSON.stringify(statement), signature);
      return { statement, signature };
    },
    stored(shipmentId, kind, ref) {
      const row = ledger.receiptByRef(shipmentId, kind, ref);
      return row ? { statement: JSON.parse(row.statement), signature: row.signature } : null;
    },
  };
}

export function recordTakeover(registry, ledger, body, now) {
  record(body, ['certificate'], 'takeover request');
  const certificate = parseTakeoverEnvelope(body.certificate);
  const { statement } = certificate;
  return ledger.write(() => {
    if (!verify(null, certificate.bytes, registry.recovery.authorityKey, certificate.signatureBytes)) {
      throw new Problem(401, 'unverified_takeover', 'the takeover certificate could not be verified');
    }
    if (statement.registryFingerprint !== registry.fingerprint) {
      conflict('takeover_registry_mismatch', 'the certificate names a different registry');
    }
    if (statement.authorizedAt > now + registry.futureSkewMs) {
      throw new Problem(422, 'future_statement', 'authorizedAt exceeds the allowed future clock skew');
    }
    const latest = ledger.latestTakeover();
    const current = latest?.generation ?? 1;
    if (statement.generation === current) {
      const existing = JSON.parse(latest.certificate);
      if (JSON.stringify(existing.statement) === JSON.stringify(statement) &&
          existing.signature === certificate.signature) {
        return { replayed: true, ...takeoverView(latest) };
      }
      conflict('takeover_conflict', 'a different certificate already authorized this generation');
    }
    if (statement.generation !== current + 1) {
      conflict('takeover_generation_gap', 'the certificate must authorize the next generation in sequence');
    }
    const highWater = ledger.ledgerHighWater();
    ledger.saveTakeover({
      generation: statement.generation,
      authorizedAt: statement.authorizedAt,
      receiptPublicKey: statement.receiptPublicKey,
      ledgerHighWater: highWater,
      certificate: JSON.stringify({ statement, signature: certificate.signature }),
      recordedAt: now,
    });
    return {
      replayed: false,
      generation: statement.generation,
      authorizedAt: statement.authorizedAt,
      receiptPublicKey: statement.receiptPublicKey,
      ledgerHighWater: highWater,
    };
  });
}

function takeoverView(row) {
  return {
    generation: row.generation,
    authorizedAt: row.authorized_at,
    receiptPublicKey: row.receipt_public_key,
    ledgerHighWater: row.ledger_high_water,
  };
}

export function takeoverChain(ledger, registry) {
  const current = currentGeneration(ledger, registry);
  return {
    generation: current.generation,
    receiptPublicKey: current.receiptPublicKey,
    takeovers: ledger.takeovers().map((row) => ({
      ...takeoverView(row),
      recordedAt: row.recorded_at,
      certificate: JSON.parse(row.certificate),
    })),
  };
}

export function recoveryPauses(ledger, shipmentId, now) {
  const takeover = ledger.latestTakeover();
  if (!takeover) {
    return { generation: 1, authorizedAt: null, pauses: [] };
  }
  const pauses = [];
  for (const row of ledger.preGenerationPermits(shipmentId, takeover.generation)) {
    if (row.expires_at <= takeover.ledger_high_water) {
      continue;
    }
    pauses.push({
      code: 'permit_uncertain',
      permitId: row.id,
      status: row.status === 'active' && now >= row.expires_at ? 'expired' : row.status,
      expiresAt: row.expires_at,
    });
  }
  for (const row of ledger.recoveryConflicts(shipmentId)) {
    pauses.push({
      code: 'receipt_conflict',
      conflictId: row.id,
      conflictCode: row.code,
      legId: row.leg,
      receiptDigest: row.receipt_digest,
    });
  }
  return { generation: takeover.generation, authorizedAt: takeover.authorized_at, pauses };
}

export function recordRecoveryConflict(ledger, shipmentId, legId, code, receipt, detail, now) {
  const receiptDigest = sha256(receiptSigningBytes(receipt.statement));
  const existing = ledger.recoveryConflict(shipmentId, code, receiptDigest);
  if (existing) {
    return existing.id;
  }
  const id = ledger.saveRecoveryConflict(shipmentId, legId, code, receiptDigest,
    JSON.stringify(receipt), JSON.stringify(detail), now);
  ledger.appendAudit(shipmentId, 'receipt_conflict', 'gateway', now, {
    legId,
    code,
    receiptDigest,
    conflictId: id,
  });
  return id;
}

function receiptKeyForGeneration(registry, ledger, generation) {
  if (generation === 1) {
    return registry.recovery.receiptKey;
  }
  const takeover = ledger.takeoverByGeneration(generation);
  if (!takeover) {
    conflict('unknown_generation', 'the receipt generation is not recorded on this gateway');
  }
  return createPublicKey({ key: Buffer.from(takeover.receipt_public_key, 'base64url'), format: 'der', type: 'spki' });
}

function operatorAt(registry, id, capability, site) {
  const operator = [...registry.operators.values()].find((candidate) => candidate.id === id);
  if (!operator || operator.site !== site || !operator.capabilities.includes(capability)) {
    conflict('receipt_operator_mismatch', 'the receipt names an operator without the required capability: ' + id);
  }
}

function eventTimeOf(statement) {
  return statement.receivedAt ?? statement.recordedAt ?? statement.issuedAt ?? statement.redeemedAt;
}

function verifyPresentedReceipt(registry, ledger, shipment, envelope, current, now) {
  const statement = envelope.statement;
  if (statement.shipmentId !== shipment.id) {
    conflict('receipt_shipment_mismatch', 'the receipt belongs to another shipment');
  }
  const leg = statement.legId === undefined ? null : shipment.legsById.get(statement.legId);
  if (statement.legId !== undefined && !leg) {
    throw new Problem(404, 'leg_not_found', 'shipment leg was not found');
  }
  if (statement.generation > current.generation) {
    conflict('unknown_generation', 'the receipt generation is newer than this gateway');
  }
  const eventTime = eventTimeOf(statement);
  if (statement.generation < current.generation) {
    const boundary = ledger.takeoverByGeneration(statement.generation + 1);
    if (eventTime > boundary.authorized_at) {
      conflict('superseded_generation',
        'the receipt was signed by a superseded gateway generation after its takeover');
    }
  }
  if (eventTime > now + registry.futureSkewMs) {
    throw new Problem(422, 'future_statement', 'the receipt time exceeds the allowed future clock skew');
  }
  const key = receiptKeyForGeneration(registry, ledger, statement.generation);
  if (!verify(null, envelope.bytes, key, envelope.signatureBytes)) {
    throw new Problem(401, 'unverified_receipt', 'the receipt signature could not be verified');
  }
  if (statement.kind === 'review') {
    operatorAt(registry, statement.operator, 'witness', leg.to);
    if (statement.site !== leg.to) {
      conflict('receipt_operator_mismatch', 'the review receipt site differs from the arrival site');
    }
  } else if (statement.kind === 'permit') {
    operatorAt(registry, statement.issuedBy, 'issue', shipment.origin);
    if (statement.destination !== shipment.destination) {
      conflict('receipt_route_mismatch', 'the permit receipt names a different destination');
    }
    if (statement.expiresAt - statement.issuedAt > registry.maxPermitTtlMs) {
      conflict('receipt_permit_window', 'the permit receipt exceeds the registered ttl bound');
    }
  } else if (statement.kind === 'redemption') {
    operatorAt(registry, statement.operator, 'redeem', shipment.destination);
    if (statement.site !== shipment.destination) {
      conflict('receipt_operator_mismatch', 'the redemption receipt site differs from the destination');
    }
  }
}

function storePresentedReceipt(ledger, shipmentId, envelope) {
  const statement = envelope.statement;
  if (ledger.receiptByRef(shipmentId, statement.kind, receiptRef(statement.kind, statement))) {
    return;
  }
  ledger.saveReceipt(shipmentId, statement.kind, receiptRef(statement.kind, statement),
    statement.legId ?? null, statement.slot ?? null, statement.category ?? null,
    JSON.stringify(statement), envelope.signature);
}

function adoptIntake(ledger, shipment, envelope, now, onQuarantine) {
  const statement = envelope.statement;
  const base = { kind: 'intake', legId: statement.legId, slot: statement.slot, digest: statement.digest };
  if (statement.category === 'contradiction') {
    const accepted = ledger.evidenceByDigest(shipment.id, statement.legId, statement.digest);
    if (accepted?.category === 'canonical') {
      const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
        'receipt_evidence_mismatch', envelope, { slot: accepted.slot, category: accepted.category }, now);
      return { ...base, disposition: 'conflict', code: 'receipt_evidence_mismatch', conflictId };
    }
    const stored = ledger.receiptByRef(shipment.id, 'intake', statement.digest);
    if (stored && JSON.parse(stored.statement).category === 'canonical') {
      const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
        'conflicting_receipts', envelope, { knownDigest: statement.digest }, now);
      return { ...base, disposition: 'conflict', code: 'conflicting_receipts', conflictId };
    }
    const quarantine = ledger.quarantine(shipment.id, statement.legId);
    if (quarantine) {
      if (quarantine.triggering_digest === statement.digest && quarantine.code === statement.code) {
        storePresentedReceipt(ledger, shipment.id, envelope);
        return { ...base, disposition: 'confirmed' };
      }
      const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
        'contradiction_receipt_mismatch', envelope, { triggeringDigest: quarantine.triggering_digest }, now);
      return { ...base, disposition: 'conflict', code: 'contradiction_receipt_mismatch', conflictId };
    }
    ledger.holdLeg(shipment.id, statement.legId, statement.digest, statement.code, statement.receivedAt);
    ledger.appendAudit(shipment.id, 'leg_quarantined', 'gateway', statement.receivedAt, {
      legId: statement.legId,
      slot: statement.slot,
      digest: statement.digest,
      code: statement.code,
      adopted: true,
    });
    onQuarantine(shipment.id, statement.legId, statement.code, statement.receivedAt);
    storePresentedReceipt(ledger, shipment.id, envelope);
    return { ...base, disposition: 'adopted' };
  }
  const evidence = ledger.evidenceByDigest(shipment.id, statement.legId, statement.digest);
  if (evidence) {
    if (evidence.category === 'canonical' && evidence.slot === statement.slot &&
        evidence.received_at === statement.receivedAt) {
      storePresentedReceipt(ledger, shipment.id, envelope);
      return { ...base, disposition: 'confirmed' };
    }
    const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
      'receipt_evidence_mismatch', envelope,
      { slot: evidence.slot, category: evidence.category, receivedAt: evidence.received_at }, now);
    return { ...base, disposition: 'conflict', code: 'receipt_evidence_mismatch', conflictId };
  }
  const quarantine = ledger.quarantine(shipment.id, statement.legId);
  if (quarantine?.triggering_digest === statement.digest) {
    const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
      'receipt_quarantine_mismatch', envelope, { code: quarantine.code }, now);
    return { ...base, disposition: 'conflict', code: 'receipt_quarantine_mismatch', conflictId };
  }
  const knowns = ledger.knownAt(shipment.id, statement.legId, statement.slot);
  if (knowns.some((known) => known.digest === statement.digest)) {
    storePresentedReceipt(ledger, shipment.id, envelope);
    return { ...base, disposition: 'confirmed' };
  }
  if (knowns.length) {
    const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
      'conflicting_receipts', envelope, { knownDigest: knowns[0].digest }, now);
    return { ...base, disposition: 'conflict', code: 'conflicting_receipts', conflictId };
  }
  if (statement.slot === SEAL_SLOT) {
    const largest = ledger.knownLargestSample(shipment.id, statement.legId);
    if (largest && largest.slot >= statement.declaredCount) {
      const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
        'receipt_seal_excludes_sample', envelope, { sampleDigest: largest.digest }, now);
      return { ...base, disposition: 'conflict', code: 'receipt_seal_excludes_sample', conflictId };
    }
  } else {
    const seal = ledger.knownSeal(shipment.id, statement.legId);
    if (seal && statement.slot >= seal.count) {
      const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
        'receipt_sample_outside_seal', envelope, { sealDigest: seal.digest }, now);
      return { ...base, disposition: 'conflict', code: 'receipt_sample_outside_seal', conflictId };
    }
  }
  storePresentedReceipt(ledger, shipment.id, envelope);
  ledger.appendAudit(shipment.id, 'receipt_adopted', 'gateway', now, {
    legId: statement.legId,
    slot: statement.slot,
    digest: statement.digest,
    receivedAt: statement.receivedAt,
  });
  return { ...base, disposition: 'adopted' };
}

function adoptReview(ledger, shipment, envelope, now) {
  const statement = envelope.statement;
  const base = { kind: 'review', legId: statement.legId, requestId: statement.requestId };
  const existing = ledger.review(shipment.id, statement.legId);
  if (existing) {
    const same = existing.request_id === statement.requestId && existing.operator === statement.operator &&
      existing.site === statement.site && existing.seal_digest === statement.sealDigest &&
      existing.decision === statement.decision && existing.note === statement.note &&
      existing.recorded_at === statement.recordedAt;
    if (same) {
      storePresentedReceipt(ledger, shipment.id, envelope);
      return { ...base, disposition: 'confirmed' };
    }
    const conflictId = recordRecoveryConflict(ledger, shipment.id, statement.legId,
      'conflicting_reviews', envelope, { requestId: existing.request_id }, now);
    return { ...base, disposition: 'conflict', code: 'conflicting_reviews', conflictId };
  }
  ledger.saveReview(shipment.id, statement.legId, {
    requestId: statement.requestId,
    operator: statement.operator,
    site: statement.site,
    sealDigest: statement.sealDigest,
    decision: statement.decision,
    note: statement.note,
    recordedAt: statement.recordedAt,
  });
  ledger.appendAudit(shipment.id, 'review_recorded', statement.operator, statement.recordedAt, {
    legId: statement.legId,
    decision: statement.decision,
    sealDigest: statement.sealDigest,
    requestId: statement.requestId,
    adopted: true,
  });
  storePresentedReceipt(ledger, shipment.id, envelope);
  return { ...base, disposition: 'adopted' };
}

function adoptPermit(ledger, shipment, envelope, now) {
  const statement = envelope.statement;
  const base = { kind: 'permit', permitId: statement.permitId };
  const existing = ledger.permit(shipment.id, statement.permitId);
  if (existing) {
    const same = existing.issued_by === statement.issuedBy && existing.destination === statement.destination &&
      existing.issued_at === statement.issuedAt && existing.expires_at === statement.expiresAt &&
      JSON.parse(existing.proof).digest === statement.proofDigest;
    if (same) {
      storePresentedReceipt(ledger, shipment.id, envelope);
      return { ...base, disposition: 'confirmed' };
    }
    const conflictId = recordRecoveryConflict(ledger, shipment.id, null,
      'permit_receipt_mismatch', envelope, { permitId: statement.permitId }, now);
    return { ...base, disposition: 'conflict', code: 'permit_receipt_mismatch', conflictId };
  }
  const active = ledger.activePermit(shipment.id);
  if (active) {
    if (active.expires_at <= statement.issuedAt) {
      ledger.finalizePermit(active.id, 'expired', active.expires_at);
      ledger.appendAudit(shipment.id, 'permit_expired', 'gateway', now, {
        permitId: active.id,
        expiresAt: active.expires_at,
      });
    } else {
      const conflictId = recordRecoveryConflict(ledger, shipment.id, null,
        'overlapping_permits', envelope, { activePermitId: active.id }, now);
      return { ...base, disposition: 'conflict', code: 'overlapping_permits', conflictId };
    }
  }
  const priorQuarantine = shipment.legs
    .map((leg) => ({ legId: leg.id, quarantine: ledger.quarantine(shipment.id, leg.id) }))
    .find(({ quarantine }) => quarantine && quarantine.recorded_at < statement.issuedAt);
  if (priorQuarantine) {
    const conflictId = recordRecoveryConflict(ledger, shipment.id, priorQuarantine.legId,
      'permit_after_quarantine', envelope, { permitId: statement.permitId }, now);
    return { ...base, disposition: 'conflict', code: 'permit_after_quarantine', conflictId };
  }
  ledger.savePermit(shipment.id, {
    id: statement.permitId,
    requestId: 'recovered-' + statement.permitId,
    issuedBy: statement.issuedBy,
    destination: statement.destination,
    ttlMs: statement.expiresAt - statement.issuedAt,
    issuedAt: statement.issuedAt,
    expiresAt: statement.expiresAt,
    proof: { digest: statement.proofDigest, body: null },
  }, statement.generation);
  ledger.appendAudit(shipment.id, 'permit_adopted', statement.issuedBy, statement.issuedAt, {
    permitId: statement.permitId,
    destination: statement.destination,
    proofDigest: statement.proofDigest,
    generation: statement.generation,
  });
  const revoking = shipment.legs
    .map((leg) => ({ legId: leg.id, quarantine: ledger.quarantine(shipment.id, leg.id) }))
    .filter(({ quarantine }) => quarantine &&
      quarantine.recorded_at >= statement.issuedAt && quarantine.recorded_at < statement.expiresAt)
    .sort((left, right) => left.quarantine.recorded_at - right.quarantine.recorded_at)[0];
  if (revoking) {
    ledger.finalizePermit(statement.permitId, 'revoked', revoking.quarantine.recorded_at);
    ledger.appendAudit(shipment.id, 'permit_revoked', 'gateway', revoking.quarantine.recorded_at, {
      permitId: statement.permitId,
      legId: revoking.legId,
      code: revoking.quarantine.code,
    });
  }
  storePresentedReceipt(ledger, shipment.id, envelope);
  return { ...base, disposition: 'adopted' };
}

function adoptRedemption(ledger, shipment, envelope, now) {
  const statement = envelope.statement;
  const base = { kind: 'redemption', permitId: statement.permitId, requestId: statement.requestId };
  const permit = ledger.permit(shipment.id, statement.permitId);
  if (!permit) {
    throw new Problem(409, 'recovery_permit_unknown',
      'the redemption names a permit that has not been adopted on this gateway');
  }
  const existing = ledger.redemption(permit.id);
  if (existing) {
    const same = existing.request_id === statement.requestId && existing.operator === statement.operator &&
      existing.site === statement.site && existing.redeemed_at === statement.redeemedAt;
    if (same) {
      storePresentedReceipt(ledger, shipment.id, envelope);
      return { ...base, disposition: 'confirmed' };
    }
    const conflictId = recordRecoveryConflict(ledger, shipment.id, null,
      'conflicting_redemptions', envelope, { permitId: permit.id }, now);
    return { ...base, disposition: 'conflict', code: 'conflicting_redemptions', conflictId };
  }
  if (permit.status !== 'active') {
    const conflictId = recordRecoveryConflict(ledger, shipment.id, null,
      'redemption_after_finalization', envelope, { permitId: permit.id, status: permit.status }, now);
    return { ...base, disposition: 'conflict', code: 'redemption_after_finalization', conflictId };
  }
  if (statement.redeemedAt < permit.issued_at || statement.redeemedAt >= permit.expires_at) {
    const conflictId = recordRecoveryConflict(ledger, shipment.id, null,
      'redemption_outside_window', envelope, { permitId: permit.id }, now);
    return { ...base, disposition: 'conflict', code: 'redemption_outside_window', conflictId };
  }
  ledger.saveRedemption(permit.id, statement.requestId,
    { id: statement.operator, site: statement.site }, statement.redeemedAt);
  ledger.finalizePermit(permit.id, 'redeemed', statement.redeemedAt);
  ledger.appendAudit(shipment.id, 'permit_redeemed', statement.operator, statement.redeemedAt, {
    permitId: permit.id,
    requestId: statement.requestId,
    site: statement.site,
    adopted: true,
  });
  storePresentedReceipt(ledger, shipment.id, envelope);
  return { ...base, disposition: 'adopted' };
}

const ADOPTERS = {
  intake: adoptIntake,
  review: adoptReview,
  permit: adoptPermit,
  redemption: adoptRedemption,
};

export function adoptReceipts(registry, ledger, shipment, body, now, onQuarantine) {
  record(body, ['receipts'], 'recovery presentation');
  const envelopes = list(body.receipts, 1, 16, 'recovery.receipts').map(parseReceiptEnvelope);
  return ledger.write(() => {
    const current = currentGeneration(ledger, registry);
    for (const envelope of envelopes) {
      verifyPresentedReceipt(registry, ledger, shipment, envelope, current, now);
    }
    const results = new Array(envelopes.length);
    const order = { intake: 0, review: 1, permit: 2, redemption: 3 };
    envelopes
      .map((envelope, index) => ({ envelope, index }))
      .sort((left, right) => order[left.envelope.statement.kind] - order[right.envelope.statement.kind])
      .forEach(({ envelope, index }) => {
        results[index] = ADOPTERS[envelope.statement.kind](ledger, shipment, envelope, now, onQuarantine);
      });
    return { generation: current.generation, results };
  });
}

export function verifyPortableReceipt(config, bundle) {
  record(bundle, ['receipt', 'takeovers'], 'receipt bundle');
  const registry = readRegistry(config);
  const envelope = parseReceiptEnvelope(bundle.receipt);
  const certificates = list(bundle.takeovers, 0, 64, 'receipt bundle takeovers').map(parseTakeoverEnvelope);
  const statement = envelope.statement;
  if (!registry.shipments.has(statement.shipmentId)) {
    throw new Problem(404, 'shipment_not_found', 'the receipt names an unregistered shipment');
  }
  let key;
  if (statement.generation === 1) {
    if (certificates.length) {
      conflict('unknown_generation', 'a first-generation receipt cannot follow a takeover chain');
    }
    key = registry.recovery.receiptKey;
  } else {
    if (certificates.length !== statement.generation - 1) {
      conflict('unknown_generation', 'the takeover chain must cover every generation up to the receipt');
    }
    certificates.forEach((certificate, index) => {
      if (certificate.statement.generation !== index + 2) {
        conflict('takeover_generation_gap', 'the takeover chain is not contiguous');
      }
      if (certificate.statement.registryFingerprint !== registry.fingerprint) {
        conflict('takeover_registry_mismatch', 'the certificate names a different registry');
      }
      if (!verify(null, certificate.bytes, registry.recovery.authorityKey, certificate.signatureBytes)) {
        throw new Problem(401, 'unverified_takeover', 'a takeover certificate could not be verified');
      }
    });
    key = createPublicKey({
      key: Buffer.from(certificates.at(-1).statement.receiptPublicKey, 'base64url'),
      format: 'der',
      type: 'spki',
    });
  }
  if (!verify(null, envelope.bytes, key, envelope.signatureBytes)) {
    throw new Problem(401, 'unverified_receipt', 'the receipt signature could not be verified');
  }
  return {
    verified: true,
    kind: statement.kind,
    generation: statement.generation,
    shipmentId: statement.shipmentId,
  };
}
