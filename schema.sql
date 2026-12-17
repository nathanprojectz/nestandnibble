CREATE TABLE IF NOT EXISTS records (
  collection TEXT NOT NULL,
  id         TEXT NOT NULL,
  data       TEXT NOT NULL,
  updated    INTEGER NOT NULL,
  PRIMARY KEY (collection, id)
);
CREATE INDEX IF NOT EXISTS idx_records_updated ON records (collection, updated);

CREATE TABLE IF NOT EXISTS codes (
  id      TEXT PRIMARY KEY,
  hash    TEXT NOT NULL,
  k       TEXT NOT NULL,
  exp     INTEGER NOT NULL,
  tries   INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  hash    TEXT PRIMARY KEY,
  exp     INTEGER NOT NULL,
  created INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_data (
  collection TEXT NOT NULL,
  doc_id     TEXT NOT NULL,
  payload    TEXT NOT NULL,
  updated_at INTEGER,
  updated_by TEXT,
  PRIMARY KEY (collection, doc_id)
);
