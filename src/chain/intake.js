import { authorizeEnvelope, MAX_SAMPLES, parseEnvelope } from '../wire/envelope.js';

export const SEAL_SLOT = -1;

export function sealCount(row) {
  return row ? JSON.parse(row.wire).statement.payload.sampleCount : null;
}

function declaredCountOf(envelope) {
  return envelope.statement.kind === 'seal' ? envelope.statement.payload.sampleCount : null;
}

function issueIntakeReceipt(desk, envelope, slot, category, code, receivedAt) {
  const { shipmentId, legId } = envelope.statement;
  return desk.issue('intake', {
    shipmentId,
    legId,
    slot,
    digest: envelope.digest,
    category,
    code,
    declaredCount: declaredCountOf(envelope),
    receivedAt,
  });
}

function confirmedReceipt(ledger, desk, envelope, known) {
  const { shipmentId, legId } = envelope.statement;
  const stored = desk.stored(shipmentId, 'intake', envelope.digest);
  if (stored) {
    return stored;
  }
  const quarantine = known.category === 'contradiction' ? ledger.quarantine(shipmentId, legId) : null;
  return desk.issue('intake', {
    shipmentId,
    legId,
    slot: known.slot,
    digest: envelope.digest,
    category: known.category,
    code: quarantine?.code ?? null,
    declaredCount: declaredCountOf(envelope),
    receivedAt: known.received_at,
  });
}

function contradiction(ledger, envelope, slot, now, code, otherDigest, desk) {
  const { shipmentId, legId, deviceId } = envelope.statement;
  ledger.saveEvidence(envelope, slot, 'contradiction', now);
  ledger.holdLeg(shipmentId, legId, envelope.digest, code, now);
  ledger.appendAudit(shipmentId, 'leg_quarantined', deviceId, now, {
    legId,
    slot,
    digest: envelope.digest,
    otherDigest,
    code,
  });
  const receipt = issueIntakeReceipt(desk, envelope, slot, 'contradiction', code, now);
  return {
    disposition: 'quarantined',
    digest: envelope.digest,
    receivedAt: now,
    changed: true,
    code,
    receipt,
  };
}

function restore(ledger, envelope, slot, matching, now) {
  const { shipmentId, legId, deviceId, kind, payload } = envelope.statement;
  const receivedAt = matching.received_at;
  ledger.saveEvidence(envelope, slot, 'canonical', receivedAt);
  ledger.appendAudit(shipmentId, 'evidence_restored', deviceId, now, {
    legId,
    slot,
    digest: envelope.digest,
    originalReceivedAt: receivedAt,
  });
  const receipt = { statement: JSON.parse(matching.statement), signature: matching.signature };
  const conflicts = [];
  if (kind === 'seal') {
    const excluded = ledger.canonicalThrough(shipmentId, legId, payload.sampleCount, MAX_SAMPLES - 1);
    if (excluded.length) {
      conflicts.push({
        code: 'restoration_excludes_samples',
        receipt,
        detail: { digests: excluded.map((row) => row.digest) },
      });
    }
  } else {
    const seal = ledger.canonicalAt(shipmentId, legId, SEAL_SLOT);
    if (seal && payload.seq >= sealCount(seal)) {
      conflicts.push({
        code: 'restoration_outside_seal',
        receipt,
        detail: { sealDigest: seal.digest },
      });
    }
  }
  return { disposition: 'accepted', digest: envelope.digest, receivedAt, restored: true, receipt, conflicts };
}

function intake(ledger, envelope, now, desk) {
  const { statement, digest } = envelope;
  const { shipmentId, legId, deviceId, kind, payload } = statement;
  const known = ledger.evidenceByDigest(shipmentId, legId, digest);
  if (known) {
    return {
      digest,
      disposition: 'duplicate',
      originalDisposition: known.category === 'canonical' ? 'accepted' : 'quarantined',
      receivedAt: known.received_at,
      receipt: confirmedReceipt(ledger, desk, envelope, known),
    };
  }
  const slot = kind === 'sample' ? payload.seq : SEAL_SLOT;
  const knowns = ledger.knownAt(shipmentId, legId, slot);
  const matching = knowns.find((candidate) => candidate.digest === digest);
  if (matching) {
    return restore(ledger, envelope, slot, matching, now);
  }
  const quarantine = ledger.quarantine(shipmentId, legId);
  if (quarantine) {
    return {
      digest,
      disposition: 'closed',
      code: quarantine.code,
    };
  }
  if (knowns.length) {
    return contradiction(ledger, envelope, slot, now, 'conflicting_slot', knowns[0].digest, desk);
  }
  if (kind === 'seal') {
    const largest = ledger.knownLargestSample(shipmentId, legId);
    if (largest && largest.slot >= payload.sampleCount) {
      return contradiction(ledger, envelope, slot, now, 'seal_excludes_sample', largest.digest, desk);
    }
  } else {
    const seal = ledger.knownSeal(shipmentId, legId);
    if (seal && payload.seq >= seal.count) {
      return contradiction(ledger, envelope, slot, now, 'sample_outside_seal', seal.digest, desk);
    }
  }
  ledger.saveEvidence(envelope, slot, 'canonical', now);
  ledger.appendAudit(shipmentId, kind === 'seal' ? 'seal_received' : 'sample_received', deviceId, now, {
    legId,
    slot,
    digest,
  });
  const receipt = issueIntakeReceipt(desk, envelope, slot, 'canonical', null, now);
  return { disposition: 'accepted', digest, receivedAt: now, receipt };
}

export function ingestEvidence(registry, ledger, wire, now, desk, hooks) {
  const envelope = parseEnvelope(wire);
  const { shipment, leg } = authorizeEnvelope(registry, envelope, now);
  return ledger.write(() => {
    const { changed, conflicts, ...receipt } = intake(ledger, envelope, now, desk);
    if (changed) {
      hooks.onQuarantine(shipment.id, leg.id, receipt.code);
    }
    for (const item of conflicts ?? []) {
      hooks.onConflict(shipment.id, leg.id, item.code, item.receipt, item.detail);
    }
    return receipt;
  });
}
