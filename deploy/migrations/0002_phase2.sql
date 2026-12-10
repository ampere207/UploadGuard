-- Phase 2: per-variant output metadata for serving (key, sha256, type, size), and an
-- index for the AWAITING_UPLOAD expiry sweeper.
ALTER TABLE verdicts ADD COLUMN outputs JSONB NOT NULL DEFAULT '{}';
CREATE INDEX files_status_created_idx ON files (status, created_at);
