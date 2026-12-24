CREATE TABLE IF NOT EXISTS receipts (
  id TEXT PRIMARY KEY,
  lane TEXT NOT NULL,
  status TEXT NOT NULL,
  target TEXT NOT NULL,
  cosm2_wire TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_receipts_created_at ON receipts(created_at DESC);

CREATE TABLE IF NOT EXISTS challenges (
  id TEXT PRIMARY KEY,
  receipt_id TEXT NOT NULL,
  author TEXT NOT NULL,
  summary TEXT NOT NULL,
  repro TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenges_receipt_id ON challenges(receipt_id, created_at DESC);
