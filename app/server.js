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
      alias TEXT,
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
    CREATE TABLE IF NOT EXISTS etag_hits (
      id INTEGER PRIMARY KEY,
      ts INTEGER NOT NULL,
      ip TEXT,
      etag TEXT,
      if_none_match TEXT,
      device_hint TEXT
    );
  `);

  // 🔧 Migrações leves
  if (!(await columnExists(db, "page_events", "device_hash"))) {
    await db.exec(`ALTER TABLE page_events ADD COLUMN device_hash TEXT`);
  }
  if (!(await columnExists(db, "page_events", "alias"))) {
    await db.exec(`ALTER TABLE page_events ADD COLUMN alias TEXT`);
  }

  // Índices após migração
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_tls_sni_ts ON tls_events(sni, ts);`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_page_device_ts ON page_events(device_hash, ts);`);
  await db.exec(`CREATE INDEX IF NOT EXISTS idx_page_alias_ts ON page_events(alias, ts);`);
}

// ---------- Views ----------
app.get("/", (req, res) => {
  // aceita ?alias=... também
  res.render("index", { DOMAIN_CDN, PRESET_ALIAS: (req.query.alias || "").toString() });
});

app.get("/dashboard", (req, res) => res.render("dashboard"));
app.get("/devices", (req, res) => res.render("devices"));
app.get("/device/:hash", (req, res) => res.render("device", { HASH: req.params.hash }));

// ---------- Coleta ----------
app.post("/collect", async (req, res) => {
  try {
    const ts = Date.now();
    const ip =
      (req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
      req.socket.remoteAddress;
    const ua = req.headers["user-agent"] || "";
    const payload = req.body || {};

    // alias pode vir do body ou da query (?alias=)
    let alias = (payload.alias ?? req.query.alias ?? "").toString().trim();
    if (alias.length > 128) alias = alias.slice(0, 128);

    const { serverStable, server_device_hash } = pickStableForServer(payload);
    const fp_hash = stableHash(payload); // fingerprint completo (pode variar por sessão)

    await db.run(
      `INSERT INTO page_events (ts, ip, ua, alias, data_json, fp_hash, device_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ts,
      ip,
      ua,
      alias || null,
      JSON.stringify({ client: payload, serverStable }),
      fp_hash,
      server_device_hash
    );

    res.json({ ok: true, device_hash: server_device_hash, fp_hash, alias, ts });
  } catch (e) {
    console.error("collect error:", e);
    res.status(500).json({ ok: false });
  }
});

// ---------- Beacon/ETag (opcional, já incluso) ----------
app.get("/beacon", async (req, res) => {
  try {
    const ts = Date.now();
    const ip =
      (req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
      req.socket.remoteAddress;
    const device_hint = (req.query.h || "").toString().slice(0, 128);
    const inm = (req.headers["if-none-match"] || "").toString();

    // define um ETag “por device”
    if (device_hint) res.setHeader("ETag", `"${device_hint}"`);
    res.setHeader("Cache-Control", "public, max-age=31536000, immutable");

    await db.run(
      `INSERT INTO etag_hits (ts, ip, etag, if_none_match, device_hint)
       VALUES (?, ?, ?, ?, ?)`,
      ts, ip, device_hint ? `"${device_hint}"` : null, inm || null, device_hint || null
    );

    if (inm && device_hint && inm.replace(/W\//, "") === `"${device_hint}"`) {
      res.status(304).end();
    } else {
      res.status(200).type("text/plain").send("ok");
    }
  } catch (e) {
    console.error("beacon error:", e);
    res.status(200).type("text/plain").send("ok");
  }
});

// ---------- API ----------
app.get("/correlations", async (req, res) => {
  try {
    const windowSec = Number(req.query.window || 90);      // ±90s
    const now = Date.now();
    const lookbackMs = 30 * 60 * 1000;                     // 30min

    const rows = await db.all(
      `SELECT p.id as page_id, p.ts as pts, p.ip as pip, p.ua, p.alias,
              p.fp_hash, p.device_hash,
              t.id as tls_id, t.ts as tts, t.orig_h, t.resp_h, t.resp_p, t.ja3, t.ja3s, t.sni
       FROM page_events p
       JOIN tls_events t
         ON lower(t.sni) = lower(?)
        AND t.ts BETWEEN ((p.ts/1000) - ?) AND ((p.ts/1000) + ?)
       WHERE p.ts BETWEEN ? AND ?
       ORDER BY p.ts DESC
       LIMIT 400`,
      DOMAIN_CDN, windowSec, windowSec, now - lookbackMs, now
    );
    res.json({ rows });
  } catch (e) {
    console.error("correlations error:", e);
    res.status(500).json({ rows: [] });
  }
});

// Lista agregada de devices
app.get("/api/devices", async (req, res) => {
  try {
    const now = Date.now();
    const lookbackMs = Number(req.query.lookback_ms || 24 * 60 * 60 * 1000); // padrão 24h
    const since = now - lookbackMs;

    const devices = await db.all(
      `SELECT device_hash,
              MIN(ts) AS first_ts,
              MAX(ts) AS last_ts,
              COUNT(*) AS sessions,
              COUNT(DISTINCT ip) AS ips,
              GROUP_CONCAT(DISTINCT alias) AS aliases
       FROM page_events
       WHERE device_hash IS NOT NULL
         AND ts BETWEEN ? AND ?
       GROUP BY device_hash
       ORDER BY last_ts DESC
       LIMIT 200`,
      since, now
    );

    // conta variantes JA3 por device (janela maior para robustez)
    const windowSec = 120;
    for (const d of devices) {
      const row = await db.get(
        `SELECT COUNT(DISTINCT t.ja3) AS ja3_variants
         FROM tls_events t
         WHERE lower(t.sni) = lower(?)
           AND EXISTS (
             SELECT 1 FROM page_events p
              WHERE p.device_hash = ?
                AND t.ts BETWEEN ((p.ts/1000) - ?) AND ((p.ts/1000) + ?)
           )`,
        DOMAIN_CDN, d.device_hash, windowSec, windowSec
      );
      d.ja3_variants = row?.ja3_variants || 0;
    }

    res.json({ devices });
  } catch (e) {
    console.error("api/devices error:", e);
    res.status(500).json({ devices: [] });
  }
});

// Timeline por device
app.get("/api/device/:hash", async (req, res) => {
  try {
    const device = req.params.hash;
    const now = Date.now();
    const lookbackMs = Number(req.query.lookback_ms || 24 * 60 * 60 * 1000);
    const since = now - lookbackMs;
    const windowSec = Number(req.query.window || 90);

    const pages = await db.all(
      `SELECT id, ts, ip, ua, alias, fp_hash
       FROM page_events
       WHERE device_hash = ?
         AND ts BETWEEN ? AND ?
       ORDER BY ts DESC
       LIMIT 500`,
      device, since, now
    );

    // associação N:1 (vários TLS para uma page_event). pegamos os mais próximos.
    const items = [];
    for (const p of pages) {
      const tls = await db.all(
        `SELECT t.ts, t.ja3, t.ja3s, t.sni, t.orig_h, t.resp_h, t.resp_p
         FROM tls_events t
         WHERE lower(t.sni) = lower(?)
           AND t.ts BETWEEN ((? / 1000) - ?) AND ((? / 1000) + ?)
         ORDER BY ABS(t.ts - (?/1000)) ASC
         LIMIT 3`,
        DOMAIN_CDN, p.ts, windowSec, p.ts, windowSec, p.ts
      );
      items.push({ page: p, tls });
    }

    // alias mais recente não-nulo
    const aliasRow = await db.get(
      `SELECT alias FROM page_events
         WHERE device_hash = ? AND alias IS NOT NULL AND alias <> ''
         ORDER BY ts DESC LIMIT 1`,
      device
    );

    res.json({
      device_hash: device,
      alias: aliasRow?.alias || null,
      first_ts: pages.length ? pages.at(-1).ts : null,
      last_ts: pages.length ? pages[0].ts : null,
      sessions: pages.length,
      items
    });
  } catch (e) {
    console.error("api/device error:", e);
    res.status(500).json({ items: [] });
  }
});

(async () => {
  try {
    await initDb();
    app.listen(3000, () => console.log("App listening on :3000"));
  } catch (e) {
    console.error("init error:", e);
    setInterval(() => {}, 1 << 30);
  }
})();

