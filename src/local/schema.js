export const SCHEMA_VERSION = 2;

const EVIDENCE_TABLES = `
CREATE TABLE gateway_registry (
  slot INTEGER PRIMARY KEY CHECK (slot = 1),
  fingerprint TEXT NOT NULL
) STRICT;

CREATE TABLE evidence (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  digest TEXT NOT NULL,
  slot INTEGER NOT NULL CHECK (slot >= -1),
  category TEXT NOT NULL CHECK (category IN ('canonical', 'contradiction')),
  received_at INTEGER NOT NULL,
  wire TEXT NOT NULL CHECK (json_valid(wire)),
  PRIMARY KEY (shipment, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX evidence_canonical_slot ON evidence (shipment, leg, slot)
WHERE category = 'canonical';

CREATE TABLE quarantine (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  triggering_digest TEXT NOT NULL,
  code TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (shipment, leg)
) STRICT, WITHOUT ROWID;

CREATE TABLE reviews (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'hold')),
  note TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (shipment, leg)
) STRICT, WITHOUT ROWID;

CREATE TABLE permits (
  id TEXT PRIMARY KEY,
  shipment TEXT NOT NULL,
  issue_request TEXT NOT NULL,
  issued_by TEXT NOT NULL,
  destination TEXT NOT NULL,
  ttl_ms INTEGER NOT NULL CHECK (ttl_ms > 0),
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  proof TEXT NOT NULL CHECK (json_valid(proof)),
  status TEXT NOT NULL CHECK (status IN ('active', 'redeemed', 'expired', 'revoked')),
  finalized_at INTEGER,
  issued_generation INTEGER NOT NULL CHECK (issued_generation >= 1),
  CONSTRAINT complete_state CHECK ((status = 'active') = (finalized_at IS NULL)),
  UNIQUE (shipment, issue_request)
) STRICT;

CREATE UNIQUE INDEX shipment_single_active_permit ON permits (shipment) WHERE status = 'active';
CREATE UNIQUE INDEX shipment_single_redemption ON permits (shipment) WHERE status = 'redeemed';
CREATE INDEX shipment_permit_history ON permits (shipment, issued_at, id);

CREATE TABLE redemptions (
  permit TEXT PRIMARY KEY REFERENCES permits(id),
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  redeemed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  shipment TEXT NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  at INTEGER NOT NULL,
  facts TEXT NOT NULL CHECK (json_valid(facts))
) STRICT;

CREATE INDEX shipment_audit_order ON audit (shipment, id);
`;

const RECOVERY_TABLES = `
CREATE TABLE takeovers (
  generation INTEGER PRIMARY KEY CHECK (generation >= 2),
  authorized_at INTEGER NOT NULL,
  receipt_public_key TEXT NOT NULL,
  ledger_high_water INTEGER NOT NULL,
  certificate TEXT NOT NULL CHECK (json_valid(certificate)),
  recorded_at INTEGER NOT NULL
) STRICT;

CREATE TABLE receipts (
  shipment TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('intake', 'review', 'permit', 'redemption')),
  ref TEXT NOT NULL,
  leg TEXT,
  slot INTEGER,
  category TEXT CHECK (category IN ('canonical', 'contradiction')),
  statement TEXT NOT NULL CHECK (json_valid(statement)),
  signature TEXT NOT NULL,
  PRIMARY KEY (shipment, kind, ref)
) STRICT, WITHOUT ROWID;

CREATE INDEX intake_receipt_slots ON receipts (shipment, leg, slot) WHERE kind = 'intake';

CREATE TABLE recovery_conflicts (
  id INTEGER PRIMARY KEY,
  shipment TEXT NOT NULL,
  leg TEXT,
  code TEXT NOT NULL,
  receipt_digest TEXT NOT NULL,
  receipt TEXT NOT NULL CHECK (json_valid(receipt)),
  detail TEXT NOT NULL CHECK (json_valid(detail)),
  recorded_at INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX recovery_conflict_dedup ON recovery_conflicts (shipment, code, receipt_digest);
`;

export const SCHEMA = EVIDENCE_TABLES + RECOVERY_TABLES;

// Baseline 001 ledger layout, kept frozen so backups taken before portable
// receipts existed can be opened and migrated by the standby gateway.
export const SCHEMA_V1 = `
CREATE TABLE gateway_registry (
  slot INTEGER PRIMARY KEY CHECK (slot = 1),
  fingerprint TEXT NOT NULL
) STRICT;

CREATE TABLE evidence (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  digest TEXT NOT NULL,
  slot INTEGER NOT NULL CHECK (slot >= -1),
  category TEXT NOT NULL CHECK (category IN ('canonical', 'contradiction')),
  received_at INTEGER NOT NULL,
  wire TEXT NOT NULL CHECK (json_valid(wire)),
  PRIMARY KEY (shipment, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX evidence_canonical_slot ON evidence (shipment, leg, slot)
WHERE category = 'canonical';

CREATE TABLE quarantine (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  triggering_digest TEXT NOT NULL,
  code TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (shipment, leg),
  FOREIGN KEY (shipment, leg, triggering_digest) REFERENCES evidence (shipment, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE TABLE reviews (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'hold')),
  note TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (shipment, leg),
  FOREIGN KEY (shipment, leg, seal_digest) REFERENCES evidence (shipment, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE TABLE permits (
  id TEXT PRIMARY KEY,
  shipment TEXT NOT NULL,
  issue_request TEXT NOT NULL,
  issued_by TEXT NOT NULL,
  destination TEXT NOT NULL,
  ttl_ms INTEGER NOT NULL CHECK (ttl_ms > 0),
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  proof TEXT NOT NULL CHECK (json_valid(proof)),
  status TEXT NOT NULL CHECK (status IN ('active', 'redeemed', 'expired', 'revoked')),
  finalized_at INTEGER,
  CONSTRAINT complete_state CHECK ((status = 'active') = (finalized_at IS NULL)),
  UNIQUE (shipment, issue_request)
) STRICT;

CREATE UNIQUE INDEX shipment_single_active_permit ON permits (shipment) WHERE status = 'active';
CREATE UNIQUE INDEX shipment_single_redemption ON permits (shipment) WHERE status = 'redeemed';
CREATE INDEX shipment_permit_history ON permits (shipment, issued_at, id);

CREATE TABLE redemptions (
  permit TEXT PRIMARY KEY REFERENCES permits(id),
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  redeemed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  shipment TEXT NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  at INTEGER NOT NULL,
  facts TEXT NOT NULL CHECK (json_valid(facts))
) STRICT;

CREATE INDEX shipment_audit_order ON audit (shipment, id);
`;

// Recovery adoption must be able to record quarantines and reviews whose
// signed evidence has not been restored yet, so the v1 foreign keys to the
// evidence table are rebuilt away and permits learn their issuing generation.
export const MIGRATE_FROM_V1 = `
CREATE TABLE quarantine_v2 (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  triggering_digest TEXT NOT NULL,
  code TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (shipment, leg)
) STRICT, WITHOUT ROWID;
INSERT INTO quarantine_v2 SELECT shipment, leg, triggering_digest, code, recorded_at FROM quarantine;
DROP TABLE quarantine;
ALTER TABLE quarantine_v2 RENAME TO quarantine;

CREATE TABLE reviews_v2 (
  shipment TEXT NOT NULL,
  leg TEXT NOT NULL,
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'hold')),
  note TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (shipment, leg)
) STRICT, WITHOUT ROWID;
INSERT INTO reviews_v2 SELECT shipment, leg, request_id, operator, site, seal_digest, decision, note, recorded_at FROM reviews;
DROP TABLE reviews;
ALTER TABLE reviews_v2 RENAME TO reviews;

ALTER TABLE permits ADD COLUMN issued_generation INTEGER NOT NULL DEFAULT 1 CHECK (issued_generation >= 1);
` + RECOVERY_TABLES + `
PRAGMA user_version = 2;
`;
