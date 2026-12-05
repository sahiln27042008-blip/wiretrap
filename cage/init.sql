CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  balance BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS payments (
  id SERIAL PRIMARY KEY,
  order_id TEXT NOT NULL,
  amount BIGINT NOT NULL,
  fencing_token BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS leases (
  resource TEXT PRIMARY KEY,
  holder TEXT NOT NULL,
  fencing_token BIGINT NOT NULL DEFAULT 1,
  expires_at_ms BIGINT NOT NULL
);

INSERT INTO accounts (id, balance) VALUES ('cust-1', 10000) ON CONFLICT (id) DO NOTHING;
INSERT INTO leases (resource, holder, fencing_token, expires_at_ms) VALUES ('payment-writer', 'none', 1, 0) ON CONFLICT (resource) DO NOTHING;
