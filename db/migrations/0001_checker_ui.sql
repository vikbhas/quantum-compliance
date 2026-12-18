-- Migration 0001: checker-ui (docs/plans/checker-ui.md §3, docs/adr/0003-checker-ui.md).
-- Every table in this file has an expires_at column and a "-- retention:" header (lint-tested in
-- apps/web/src/server/db/migrations.test.ts). The retention sweep
-- (apps/web/src/server/retention/sweep.ts, every 15 min) deletes rows WHERE expires_at < now.
-- Grants, roles and RLS policies: db/roles.sql (applied after every migration run).
-- Never deployed before checker-ui round 2, so this file was edited in place (ADR 0003): the
-- email_leads table and the email/marketing_consent columns were removed (plan change request 9).
-- No table may store an email address (lint-tested).

-- retention: 30 days after creation (ADR 0001 "free checks 30 days"). Public TLS facts of one host; no personal data.
CREATE TABLE check_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  check_id uuid NOT NULL UNIQUE,
  host text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253),
  result jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CHECK (expires_at > created_at)
);
CREATE INDEX check_snapshots_expires_at ON check_snapshots (expires_at);
-- Art. 17 runbook (README): delete every snapshot of a host.
CREATE INDEX check_snapshots_host ON check_snapshots (host);

-- retention: same as its snapshot (at most 30 days); also deleted with it (FK cascade). Only a SHA-256 of the token is stored.
CREATE TABLE share_links (
  token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  snapshot_id uuid NOT NULL REFERENCES check_snapshots (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX share_links_snapshot_id ON share_links (snapshot_id);
CREATE INDEX share_links_expires_at ON share_links (expires_at);

-- retention: pending rows 48 hours after creation (the link is valid 24 hours); confirmed rows 7 days after confirmation. No email address is stored (M-1(e)): recipient_key is the P-RCPT HMAC of the canonical address, deleted with the row.
CREATE TABLE report_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  snapshot_id uuid NOT NULL REFERENCES check_snapshots (id) ON DELETE CASCADE,
  recipient_key text NOT NULL CHECK (recipient_key ~ '^[0-9a-f]{64}$'),
  locale text NOT NULL CHECK (locale IN ('en', 'de')),
  consent_text_version text NOT NULL CHECK (char_length(consent_text_version) BETWEEN 1 AND 32),
  confirm_token_hash bytea NOT NULL UNIQUE CHECK (octet_length(confirm_token_hash) = 32),
  status text NOT NULL CHECK (status IN ('pending', 'confirmed')),
  downloads smallint NOT NULL DEFAULT 0 CHECK (downloads BETWEEN 0 AND 5),
  created_at timestamptz NOT NULL,
  confirmed_at timestamptz,
  expires_at timestamptz NOT NULL,
  CHECK ((status = 'confirmed') = (confirmed_at IS NOT NULL))
);
CREATE INDEX report_requests_snapshot_id ON report_requests (snapshot_id);
CREATE INDEX report_requests_expires_at ON report_requests (expires_at);

-- E1: RLS on every table in this file. Policies exist only for the app roles (db/roles.sql);
-- PUBLIC, anon and authenticated have no policy and no grant.
ALTER TABLE check_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_requests ENABLE ROW LEVEL SECURITY;
