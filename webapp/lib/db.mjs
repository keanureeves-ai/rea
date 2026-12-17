// Storage: Postgres when DATABASE_URL is set (production on Render), otherwise
// Node's built-in SQLite in DATA_DIR (local development). Queries are written
// with `?` placeholders and translated for Postgres.
import fs from "node:fs";
import path from "node:path";

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    input TEXT NOT NULL,
    target TEXT,
    error TEXT,
    report TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS steps (
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    label TEXT NOT NULL,
    command TEXT NOT NULL,
    args TEXT NOT NULL,
    status TEXT NOT NULL,
    progress TEXT,
    result TEXT,
    error TEXT,
    started_at TEXT,
    finished_at TEXT,
    PRIMARY KEY (job_id, seq)
  )`,
  `CREATE TABLE IF NOT EXISTS events (
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    PRIMARY KEY (job_id, seq)
  )`,
  `CREATE TABLE IF NOT EXISTS files (
    job_id TEXT NOT NULL,
    name TEXT NOT NULL,
    mime TEXT NOT NULL,
    content TEXT NOT NULL,
    PRIMARY KEY (job_id, name)
  )`,
];

function toPg(sql) {
  let i = 0;
  return sql.replace(/\?/g, () => `$${++i}`);
}

export async function openDatabase({ databaseUrl, dataDir }) {
  if (databaseUrl) {
    const { default: pg } = await import("pg");
    const pool = new pg.Pool({
      connectionString: databaseUrl,
      max: 5,
      ssl: /localhost|127\.0\.0\.1/.test(databaseUrl) ? false : { rejectUnauthorized: false },
    });
    for (const statement of SCHEMA) await pool.query(statement);
    return {
      kind: "postgres",
      async all(sql, params = []) {
        return (await pool.query(toPg(sql), params)).rows;
      },
      async get(sql, params = []) {
        return (await pool.query(toPg(sql), params)).rows[0];
      },
      async run(sql, params = []) {
        await pool.query(toPg(sql), params);
      },
    };
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(dataDir, "rea-web.sqlite"));
  db.exec("PRAGMA journal_mode = WAL");
  for (const statement of SCHEMA) db.exec(statement);
  return {
    kind: "sqlite",
    async all(sql, params = []) {
      return db.prepare(sql).all(...params);
    },
    async get(sql, params = []) {
      return db.prepare(sql).get(...params);
    },
    async run(sql, params = []) {
      db.prepare(sql).run(...params);
    },
  };
}
