import { createPublicKey, sign } from 'node:crypto';
import { MAX_SAMPLES } from './envelope.js';
import {
  base64url, hexDigest, identifier, integer, malformed, record, selection, timestamp,
} from './fields.js';

export const RECEIPT_VERSION = 'coldchain.receipt.v1';
export const TAKEOVER_VERSION = 'coldchain.takeover.v1';
const RECEIPT_PREFIX = 'coldchain-gateway:receipt:v1\n';
const TAKEOVER_PREFIX = 'coldchain-gateway:takeover:v1\n';

export const RECEIPT_KINDS = ['intake', 'review', 'permit', 'redemption'];
export const QUARANTINE_CODES = ['conflicting_slot', 'seal_excludes_sample', 'sample_outside_seal'];

export function receiptStatement(kind, fields) {
  switch (kind) {
    case 'intake':
      return {
        version: RECEIPT_VERSION,
        kind,
        generation: fields.generation,
        shipmentId: fields.shipmentId,
        legId: fields.legId,
        slot: fields.slot,
        digest: fields.digest,
        category: fields.category,
        code: fields.code,
        declaredCount: fields.declaredCount,
        receivedAt: fields.receivedAt,
      };
    case 'review':
      return {
        version: RECEIPT_VERSION,
        kind,
        generation: fields.generation,
        shipmentId: fields.shipmentId,
        legId: fields.legId,
        requestId: fields.requestId,
        operator: fields.operator,
        site: fields.site,
        sealDigest: fields.sealDigest,
        decision: fields.decision,
        note: fields.note,
        recordedAt: fields.recordedAt,
      };
    case 'permit':
      return {
        version: RECEIPT_VERSION,
        kind,
        generation: fields.generation,
        shipmentId: fields.shipmentId,
        permitId: fields.permitId,
        destination: fields.destination,
        issuedBy: fields.issuedBy,
        issuedAt: fields.issuedAt,
        expiresAt: fields.expiresAt,
        proofDigest: fields.proofDigest,
      };
    case 'redemption':
      return {
        version: RECEIPT_VERSION,
        kind,
        generation: fields.generation,
        shipmentId: fields.shipmentId,
        permitId: fields.permitId,
        requestId: fields.requestId,
        operator: fields.operator,
        site: fields.site,
        redeemedAt: fields.redeemedAt,
      };
    default:
      throw new Error('unknown receipt kind: ' + kind);
  }
}

export function receiptSigningBytes(statement) {
  return Buffer.from(RECEIPT_PREFIX + JSON.stringify(statement), 'utf8');
}

export function takeoverStatement(fields) {
  return {
    version: TAKEOVER_VERSION,
    registryFingerprint: fields.registryFingerprint,
    generation: fields.generation,
    authorizedAt: fields.authorizedAt,
    receiptPublicKey: fields.receiptPublicKey,
  };
}

export function takeoverSigningBytes(statement) {
  return Buffer.from(TAKEOVER_PREFIX + JSON.stringify(statement), 'utf8');
}

export function signReceipt(privateKey, statement) {
  return sign(null, receiptSigningBytes(statement), privateKey).toString('base64url');
}

export function ed25519PublicKey(value, label) {
  const keyBytes = base64url(value, 44, label);
  let key;
  try {
    key = createPublicKey({ key: keyBytes, format: 'der', type: 'spki' });
  } catch {
    malformed(label + ' must contain an Ed25519 SPKI key');
  }
  if (key.asymmetricKeyType !== 'ed25519' || !key.export({ format: 'der', type: 'spki' }).equals(keyBytes)) {
    malformed(label + ' must contain canonical Ed25519 SPKI');
  }
  return key;
}

function noteField(value) {
  if (typeof value !== 'string' || value.length > 240 || /[\p{Cc}\p{Cs}]/u.test(value)) {
    malformed('receipt note must be at most 240 characters without control characters');
  }
  return value;
}

function commonFields(value, kind) {
  return {
    generation: integer(value.generation, 1, Number.MAX_SAFE_INTEGER, 'receipt.generation'),
    shipmentId: identifier(value.shipmentId, 'receipt.shipmentId'),
    kind,
  };
}

function intakeFields(value, common) {
  record(value, [
    'version', 'kind', 'generation', 'shipmentId', 'legId', 'slot', 'digest',
    'category', 'code', 'declaredCount', 'receivedAt',
  ], 'receipt statement');
  const category = selection(value.category, ['canonical', 'contradiction'], 'receipt.category');
  const slot = integer(value.slot, -1, MAX_SAMPLES - 1, 'receipt.slot');
  let code = null;
  if (category === 'contradiction') {
    code = selection(value.code, QUARANTINE_CODES, 'receipt.code');
  } else if (value.code !== null) {
    malformed('receipt.code must be null for a canonical receipt');
  }
  let declaredCount = null;
  if (slot === -1) {
    declaredCount = integer(value.declaredCount, 1, MAX_SAMPLES, 'receipt.declaredCount');
  } else if (value.declaredCount !== null) {
    malformed('receipt.declaredCount must be null for a sample receipt');
  }
  return receiptStatement('intake', {
    ...common,
    legId: identifier(value.legId, 'receipt.legId'),
    slot,
    digest: hexDigest(value.digest, 'receipt.digest'),
    category,
    code,
    declaredCount,
    receivedAt: timestamp(value.receivedAt, 'receipt.receivedAt'),
  });
}

function reviewFields(value, common) {
  record(value, [
    'version', 'kind', 'generation', 'shipmentId', 'legId', 'requestId',
    'operator', 'site', 'sealDigest', 'decision', 'note', 'recordedAt',
  ], 'receipt statement');
  return receiptStatement('review', {
    ...common,
    legId: identifier(value.legId, 'receipt.legId'),
    requestId: identifier(value.requestId, 'receipt.requestId'),
    operator: identifier(value.operator, 'receipt.operator'),
    site: identifier(value.site, 'receipt.site'),
    sealDigest: hexDigest(value.sealDigest, 'receipt.sealDigest'),
    decision: selection(value.decision, ['approve', 'hold'], 'receipt.decision'),
    note: noteField(value.note),
    recordedAt: timestamp(value.recordedAt, 'receipt.recordedAt'),
  });
}

function permitFields(value, common) {
  record(value, [
    'version', 'kind', 'generation', 'shipmentId', 'permitId', 'destination',
    'issuedBy', 'issuedAt', 'expiresAt', 'proofDigest',
  ], 'receipt statement');
  const issuedAt = timestamp(value.issuedAt, 'receipt.issuedAt');
  const expiresAt = timestamp(value.expiresAt, 'receipt.expiresAt');
  if (expiresAt - issuedAt < 1_000) {
    malformed('receipt permit interval is below the minimum ttl');
  }
  return receiptStatement('permit', {
    ...common,
    permitId: identifier(value.permitId, 'receipt.permitId'),
    destination: identifier(value.destination, 'receipt.destination'),
    issuedBy: identifier(value.issuedBy, 'receipt.issuedBy'),
    issuedAt,
    expiresAt,
    proofDigest: hexDigest(value.proofDigest, 'receipt.proofDigest'),
  });
}

function redemptionFields(value, common) {
  record(value, [
    'version', 'kind', 'generation', 'shipmentId', 'permitId', 'requestId', 'operator', 'site', 'redeemedAt',
  ], 'receipt statement');
  return receiptStatement('redemption', {
    ...common,
    permitId: identifier(value.permitId, 'receipt.permitId'),
    requestId: identifier(value.requestId, 'receipt.requestId'),
    operator: identifier(value.operator, 'receipt.operator'),
    site: identifier(value.site, 'receipt.site'),
    redeemedAt: timestamp(value.redeemedAt, 'receipt.redeemedAt'),
  });
}

export function parseReceiptEnvelope(value) {
  record(value, ['statement', 'signature'], 'receipt');
  const raw = value.statement;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    malformed('receipt statement must be an object');
  }
  selection(raw.version, [RECEIPT_VERSION], 'receipt.version');
  const kind = selection(raw.kind, RECEIPT_KINDS, 'receipt.kind');
  const common = commonFields(raw, kind);
  const statement = {
    intake: intakeFields,
    review: reviewFields,
    permit: permitFields,
    redemption: redemptionFields,
  }[kind](raw, common);
  const signatureBytes = base64url(value.signature, 64, 'receipt.signature');
  return {
    statement,
    signature: value.signature,
    signatureBytes,
    bytes: receiptSigningBytes(statement),
  };
}

export function parseTakeoverEnvelope(value) {
  record(value, ['statement', 'signature'], 'takeover certificate');
  const raw = value.statement;
  record(raw, ['version', 'registryFingerprint', 'generation', 'authorizedAt', 'receiptPublicKey'],
    'takeover statement');
  selection(raw.version, [TAKEOVER_VERSION], 'takeover.version');
  const statement = takeoverStatement({
    registryFingerprint: hexDigest(raw.registryFingerprint, 'takeover.registryFingerprint'),
    generation: integer(raw.generation, 2, Number.MAX_SAFE_INTEGER, 'takeover.generation'),
    authorizedAt: timestamp(raw.authorizedAt, 'takeover.authorizedAt'),
    receiptPublicKey: raw.receiptPublicKey,
  });
  ed25519PublicKey(statement.receiptPublicKey, 'takeover.receiptPublicKey');
  const signatureBytes = base64url(value.signature, 64, 'takeover.signature');
  return {
    statement,
    signature: value.signature,
    signatureBytes,
    bytes: takeoverSigningBytes(statement),
  };
}
