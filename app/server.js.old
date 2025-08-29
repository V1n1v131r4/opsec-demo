import express from "express";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";
import sqlite3 from "sqlite3";
import { open } from "sqlite";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DB_PATH = process.env.DB_PATH || "/data/opsec_demo.db";
const DOMAIN_CDN = process.env.DOMAIN_CDN || "cdn.hawkinfosec.com";

function stableHash(obj) {
  const json = JSON.stringify(obj, Object.keys(obj).sort());
  return crypto.createHash("sha256").update(json).digest("hex");
}

// Apenas campos “estáveis” entram no device_hash (recalculado no servidor)
function pickStableForServer(payload) {
  const serverStable =
    payload && typeof payload.stable === "object" ? payload.stable : {};
  const server_device_hash = stableHash(serverStable);
  return { serverStable, server_device_hash };
}

const app = express();
app.set("views", path.join(__dirname, "views"));
app.set("view engine", "ejs");
app.use(express.json({ limit: "512kb" }));
app.use("/static", express.static(path.join(__dirname, "public")));

let db;

async function columnExists(dbConn, table, col) {
  const rows = await dbConn.all(`PRAGMA table_info(${table});`);
  return rows.some((r) => r.name === col);
}

async function initDb() {
  db = await open({ filename: DB_PATH, driver: sqlite3.Database });

  // PRAGMAs de robustez
  await db.exec(`
    PRAGMA journal_mode=WAL;
    PRAGMA busy_timeout=5000;
    PRAGMA synchronous=NORMAL;
  `);

  // Tabelas base
  await db.exec(`
    CREATE TABLE IF NOT EXISTS page_events (
      id INTEGER PRIMARY KEY,
      ts INTEGER NOT NULL,
      ip TEXT,
      ua TEXT,
      data_json TEXT,
      fp_hash TEXT,
      device_hash TEXT
    );
    CREATE TABLE IF NOT EXISTS tls_events (
      id INTEGER PRIMARY KEY,
      ts INTEGER NOT NULL,
      orig_h TEXT, resp_h TEXT,
      orig_p INTEGER, resp_p INTEGER,
      ja3 TEXT, ja3s TEXT, sni TEXT
    );
  `);

  // 🔧 Migração: garante a coluna antes de índices
  if (!(await columnExists(db, "page_events", "device_hash"))) {
    await db.exec(`ALTER TABLE page_events ADD COLUMN device_hash TEXT`);
  }

  // Índices após migração
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_tls_sni_ts ON tls_events(sni, ts);`);
  try {
    await db.exec(`CREATE INDEX IF NOT EXISTS idx_page_device_ts ON page_events(device_hash, ts);`);
  } catch {
    // Ignora erro de índice em esquemas antigos
  }
}

// Views
app.get("/", (req, res) => {
  res.render("index", { DOMAIN_CDN });
});

app.get("/dashboard", (req, res) => res.render("dashboard"));

// Coleta do fingerprint
app.post("/collect", async (req, res) => {
  try {
    const ts = Date.now();
    const ip =
      (req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
      req.socket.remoteAddress;
    const ua = req.headers["user-agent"] || "";
    const payload = req.body || {};

    const { serverStable, server_device_hash } = pickStableForServer(payload);
    const fp_hash = stableHash(payload); // fingerprint completo (pode variar por sessão)

    await db.run(
      `INSERT INTO page_events (ts, ip, ua, data_json, fp_hash, device_hash)
       VALUES (?, ?, ?, ?, ?, ?)`,
      ts,
      ip,
      ua,
      JSON.stringify({ client: payload, serverStable }),
      fp_hash,
      server_device_hash
    );

    res.json({ ok: true, device_hash: server_device_hash, fp_hash, ts });
  } catch (e) {
    console.error("collect error:", e);
    res.status(500).json({ ok: false });
  }
});

// API de correlação
app.get("/correlations", async (req, res) => {
  try {
    const windowSec = Number(req.query.window || 30);
    const now = Date.now();
    const rows = await db.all(
      `SELECT p.id as page_id, p.ts as pts, p.ip as pip, p.ua, p.fp_hash, p.device_hash,
              t.id as tls_id, t.ts as tts, t.orig_h, t.resp_h, t.resp_p, t.ja3, t.ja3s, t.sni
       FROM page_events p
       JOIN tls_events t
         ON t.sni = ?
        AND t.ts BETWEEN ((p.ts/1000) - ?) AND ((p.ts/1000) + ?)
       WHERE p.ts BETWEEN ? AND ?
       ORDER BY p.ts DESC
       LIMIT 200`,
      DOMAIN_CDN,
      windowSec,
      windowSec,
      now - 600000,
      now
    );
    res.json({ rows });
  } catch (e) {
    console.error("correlations error:", e);
    res.status(500).json({ rows: [] });
  }
});

(async () => {
  try {
    await initDb();
    app.listen(3000, () => console.log("App listening on :3000"));
  } catch (e) {
    console.error("init error:", e);
    // Mantém processo vivo para facilitar debug em log
    setInterval(() => {}, 1 << 30);
  }
})();

