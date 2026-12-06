import { recordReview, reviewView } from './chain/attestation.js';
import { assessShipment } from './chain/observations.js';
import { ingestEvidence } from './chain/intake.js';
import { Ledger } from './local/store.js';
import { auditPage, canonicalEvidence, readEvidence } from './release/proof.js';
import { issuePermit, permitProof, permitView, redeemPermit, respondToQuarantine } from './release/permits.js';
import {
  adoptReceipts, createReceiptDesk, recordRecoveryConflict, recordTakeover, recoveryPauses, takeoverChain,
} from './release/recovery.js';
import { Problem } from './wire/fields.js';
import { authenticateOperator, readRegistry, requireCapability } from './wire/registry.js';

function registeredShipment(registry, id) {
  const shipment = registry.shipments.get(id);
  if (!shipment) {
    throw new Problem(404, 'shipment_not_found', 'the shipment was not found');
  }
  return shipment;
}

export function createGateway({ config, database, clock = Date.now, receiptKey }) {
  const registry = readRegistry(config);
  const ledger = new Ledger(database, registry.fingerprint);
  const desk = createReceiptDesk(registry, ledger, receiptKey);

  function authorized(header, shipmentId, capability) {
    const operator = authenticateOperator(registry, header);
    const shipment = registeredShipment(registry, shipmentId);
    requireCapability(operator, capability, shipment.sites);
    return { operator, shipment };
  }

  return {
    close() {
      ledger.close();
    },

    checkpoint() {
      ledger.checkpoint();
    },

    ingest(wire) {
      const now = clock();
      return ingestEvidence(registry, ledger, wire, now, desk, {
        onQuarantine: (shipmentId, legId, code, at) => respondToQuarantine(ledger, shipmentId, legId, code, at ?? now),
        onConflict: (shipmentId, legId, code, receipt, detail) =>
          recordRecoveryConflict(ledger, shipmentId, legId, code, receipt, detail, now),
      });
    },

    review(header, shipmentId, legId, body) {
      const { shipment, operator } = authorized(header, shipmentId, 'witness');
      return recordReview(ledger, shipment, legId, operator, body, clock(), desk);
    },

    issue(header, shipmentId, body) {
      const { shipment, operator } = authorized(header, shipmentId, 'issue');
      return issuePermit(ledger, shipment, operator, body, registry.maxPermitTtlMs, clock(), desk);
    },

    redeem(header, shipmentId, permitId, body) {
      const { shipment, operator } = authorized(header, shipmentId, 'redeem');
      return redeemPermit(ledger, shipment, operator, permitId, body, clock(), desk);
    },

    status(header, shipmentId) {
      const { shipment } = authorized(header, shipmentId, 'inspect');
      const now = clock();
      return ledger.read(() => {
        const assessment = assessShipment(ledger, shipment);
        const released = ledger.redeemedPermit(shipment.id);
        const latest = ledger.latestPermits(shipment.id, 1)[0];
        const recovery = recoveryPauses(ledger, shipment.id, now);
        for (const evaluation of assessment.evaluations) {
          if (evaluation.evidence.unrestored.length) {
            recovery.pauses.push({
              code: 'evidence_unrestored',
              legId: evaluation.legId,
              digests: evaluation.evidence.unrestored.map((mark) => mark.digest),
            });
          }
        }
        return {
          shipmentId,
          origin: shipment.origin,
          destination: shipment.destination,
          evidenceEligible: assessment.eligible,
          operationalState: released ? 'released' : assessment.eligible ? 'eligible' : 'held',
          releaseDisputed: Boolean(released) && !assessment.eligible,
          releasedPermitId: released?.id ?? null,
          latestPermit: latest ? permitView(latest, now) : null,
          legs: assessment.evaluations.map((evaluation) => ({
            ...evaluation,
            review: reviewView(evaluation.review),
          })),
          recovery: {
            ...recovery,
            state: recovery.pauses.length ? 'paused' : 'normal',
          },
        };
      });
    },

    proof(header, shipmentId, permitId) {
      const { shipment } = authorized(header, shipmentId, 'inspect');
      const now = clock();
      return ledger.read(() => permitProof(ledger, shipment, permitId, now, desk));
    },

    evidence(header, shipmentId, legId, digest) {
      const { shipment } = authorized(header, shipmentId, 'inspect');
      return readEvidence(ledger, shipment, legId, digest);
    },

    canonical(header, shipmentId, legId, cursor, limit) {
      const { shipment } = authorized(header, shipmentId, 'inspect');
      return canonicalEvidence(ledger, shipment, legId, cursor, limit);
    },

    audit(header, shipmentId, cursor, limit) {
      const { shipment } = authorized(header, shipmentId, 'inspect');
      return auditPage(ledger, shipment, cursor, limit);
    },

    takeover(header, body) {
      const operator = authenticateOperator(registry, header);
      requireCapability(operator, 'recover', registry.sites);
      return recordTakeover(registry, ledger, body, clock());
    },

    takeoverChain(header) {
      authenticateOperator(registry, header);
      return ledger.read(() => takeoverChain(ledger, registry));
    },

    presentReceipts(header, shipmentId, body) {
      const { shipment } = authorized(header, shipmentId, 'recover');
      return adoptReceipts(registry, ledger, shipment, body, clock(),
        (shipmentId2, legId, code, at) => respondToQuarantine(ledger, shipmentId2, legId, code, at));
    },
  };
}
