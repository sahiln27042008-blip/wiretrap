import http from "node:http";
import pg from "pg";

const pool = new pg.Pool({
  host: process.env.PGHOST || "127.0.0.1",
  user: process.env.PGUSER || "wiretrap",
  database: process.env.PGDATABASE || "cage",
  port: 5432,
});

const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString("utf8");
  const body = raw ? JSON.parse(raw) : {};

  res.setHeader("Content-Type", "application/json");

  if (req.method === "GET" && req.url === "/balance") {
    const r = await pool.query("SELECT id, balance FROM accounts WHERE id = 'cust-1'");
    res.end(JSON.stringify({ account: r.rows[0], nowMs: Date.now() }));
    return;
  }

  if (req.method === "POST" && req.url === "/charge") {
    // Intentionally vulnerable baseline enterprise endpoint (no idempotency key check)
    // so WireTrap can prove duplicate commits, concurrent races, and negative balances.
    const orderId = body.orderId || "ord-default";
    const amount = Number(body.amount || 500);
    const fencingToken = Number(body.fencingToken || 1);
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("UPDATE accounts SET balance = balance - $1 WHERE id = 'cust-1'", [amount]);
      await client.query(
        "INSERT INTO payments (order_id, amount, fencing_token) VALUES ($1, $2, $3)",
        [orderId, amount, fencingToken]
      );
      await client.query("COMMIT");
      res.end(JSON.stringify({ ok: true, orderId, amount, nowMs: Date.now() }));
    } catch (e) {
      await client.query("ROLLBACK");
      res.statusCode = 500;
      res.end(JSON.stringify({ ok: false, error: e.message }));
    } finally {
      client.release();
    }
    return;
  }

  if (req.method === "POST" && req.url === "/jira/ticket") {
    res.end(JSON.stringify({ ok: true, ticket: "SEC-" + Math.floor(Math.random() * 1000), summary: body.summary || "" }));
    return;
  }

  res.statusCode = 404;
  res.end(JSON.stringify({ error: "not found" }));
});

const port = Number(process.env.PORT || 3001);
server.listen(port, "0.0.0.0", () => {
  console.log(`Enterprise Service listening on :${port}`);
});
