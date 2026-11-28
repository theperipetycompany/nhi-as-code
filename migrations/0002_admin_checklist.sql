-- NHI-as-Code D1 / SQLite Schema Migration 0002
-- Persistent founder/operator checklist state for the private /admin CEO Command Center.

CREATE TABLE IF NOT EXISTS admin_checklist (
  id TEXT PRIMARY KEY CHECK (length(id) >= 2 AND length(id) <= 64),
  done INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0, 1)),
  note TEXT CHECK (note IS NULL OR length(note) <= 500),
  updated_at TEXT NOT NULL
);
