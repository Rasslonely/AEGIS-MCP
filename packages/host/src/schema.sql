PRAGMA foreign_keys=ON;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=2000;
CREATE TABLE schema_version (
  version INTEGER PRIMARY KEY CHECK(version=1),
  installed_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE contexts (
  context_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  agent_run_id TEXT NOT NULL UNIQUE,
  context_version INTEGER NOT NULL CHECK(context_version>=0),
  tainted INTEGER NOT NULL CHECK(tainted IN (0,1)),
  status TEXT NOT NULL CHECK(status IN ('ACTIVE','CLOSED','BLOCKED_RECOVERY')),
  state_json TEXT NOT NULL CHECK(json_valid(state_json)),
  updated_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE approvals (
  nonce TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  arguments_sha256 TEXT NOT NULL CHECK(length(arguments_sha256)=64),
  claims_json TEXT NOT NULL CHECK(json_valid(claims_json)),
  expires_at_utc TEXT NOT NULL,
  used_at_utc TEXT,
  operation_id TEXT UNIQUE
) STRICT;
CREATE INDEX approvals_context_expiry ON approvals(context_id,expires_at_utc);
CREATE TABLE operations (
  operation_id TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  server_id TEXT NOT NULL,
  request_id_json TEXT NOT NULL CHECK(json_valid(request_id_json)),
  arguments_sha256 TEXT NOT NULL CHECK(length(arguments_sha256)=64),
  status TEXT NOT NULL CHECK(status IN ('INTENT','COMPLETED','DENIED','FAILED','OUTCOME_UNKNOWN')),
  created_at_utc TEXT NOT NULL,
  completed_at_utc TEXT
) STRICT;
CREATE INDEX operations_context ON operations(context_id,created_at_utc);
CREATE TABLE continuations (
  continuation_id TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  server_id TEXT NOT NULL,
  state_json TEXT NOT NULL CHECK(json_valid(state_json)),
  expires_at_utc TEXT NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1))
) STRICT;
CREATE TABLE catalogs (
  cache_key TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  auth_fingerprint TEXT NOT NULL,
  revision TEXT NOT NULL CHECK(revision IN ('2026-07-28','2025-11-25')),
  catalog_version INTEGER NOT NULL CHECK(catalog_version>=1),
  manifest_digest TEXT NOT NULL,
  effective_digest TEXT NOT NULL,
  snapshot_json TEXT NOT NULL CHECK(json_valid(snapshot_json)),
  received_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('APPROVED','QUARANTINED','STALE'))
) STRICT;
CREATE TABLE audit_heads (
  log_id TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL CHECK(last_seq>=0),
  public_digest TEXT NOT NULL CHECK(length(public_digest)=64),
  private_hmac TEXT NOT NULL CHECK(length(private_hmac)=64),
  mirrored_seq INTEGER NOT NULL CHECK(mirrored_seq>=0 AND mirrored_seq<=last_seq)
) STRICT;
CREATE TABLE security_events (
  log_id TEXT NOT NULL REFERENCES audit_heads(log_id),
  seq INTEGER NOT NULL CHECK(seq>=1),
  event_id TEXT NOT NULL UNIQUE,
  context_id TEXT REFERENCES contexts(context_id),
  event_json TEXT NOT NULL CHECK(json_valid(event_json)),
  public_digest TEXT NOT NULL CHECK(length(public_digest)=64),
  private_hmac TEXT NOT NULL CHECK(length(private_hmac)=64),
  PRIMARY KEY(log_id,seq)
) STRICT;
CREATE TABLE checkpoints (
  receipt_id TEXT PRIMARY KEY,
  log_id TEXT NOT NULL REFERENCES audit_heads(log_id),
  last_seq INTEGER NOT NULL CHECK(last_seq>=1),
  head_digest TEXT NOT NULL CHECK(length(head_digest)=64),
  key_id TEXT NOT NULL,
  receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json)),
  created_at_utc TEXT NOT NULL,
  UNIQUE(log_id,last_seq)
) STRICT;
CREATE TABLE writer_lease (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  owner_id TEXT NOT NULL,
  fence INTEGER NOT NULL CHECK(fence>=1),
  expires_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE oauth_tokens (
  token_key TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  issuer_uri TEXT NOT NULL,
  audience TEXT NOT NULL,
  sealed_payload_json TEXT NOT NULL CHECK(json_valid(sealed_payload_json)),
  expires_at_utc TEXT NOT NULL,
  updated_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE approval_queue (
  request_id TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  server_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  arguments_sha256 TEXT NOT NULL CHECK(length(arguments_sha256)=64),
  request_json TEXT NOT NULL CHECK(json_valid(request_json)),
  status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','DENIED','EXPIRED')),
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  decided_at_utc TEXT
) STRICT;
CREATE INDEX approval_queue_status_expiry ON approval_queue(status,expires_at_utc);
CREATE TABLE archive_segments (
  segment_id TEXT PRIMARY KEY,
  log_id TEXT NOT NULL REFERENCES audit_heads(log_id),
  first_seq INTEGER NOT NULL CHECK(first_seq>=1),
  last_seq INTEGER NOT NULL CHECK(last_seq>=first_seq),
  head_digest TEXT NOT NULL CHECK(length(head_digest)=64),
  archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64),
  archive_rel_path TEXT NOT NULL,
  checkpoint_json TEXT NOT NULL CHECK(json_valid(checkpoint_json)),
  created_at_utc TEXT NOT NULL,
  UNIQUE(log_id,first_seq,last_seq)
) STRICT;
CREATE TABLE key_rotations (
  rotation_id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('publisher','operator','receipt','approval','log_hmac','cache_hmac')),
  previous_key_id TEXT NOT NULL,
  next_key_id TEXT NOT NULL,
  rollover_digest TEXT NOT NULL CHECK(length(rollover_digest)=64),
  rotated_at_utc TEXT NOT NULL
) STRICT;
