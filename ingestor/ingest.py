import os, json, time, sqlite3, re, sys
from datetime import datetime

DB_PATH = os.environ.get("DB_PATH", "/data/opsec_demo.db")
SSL_LOG = os.environ.get("SSL_LOG", "/zeek/logs/ssl.log")  # opcional (Zeek)
EVE_LOG = os.environ.get("EVE_LOG", "/var/log/suricata/eve.json")  # Suricata

def log(*a):
    print(*a, flush=True)

def connect_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)  # autocommit
    cur  = conn.cursor()
    cur.executescript("""
        PRAGMA journal_mode=WAL;
        PRAGMA busy_timeout=5000;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS tls_events(
          id INTEGER PRIMARY KEY,
          ts INTEGER, orig_h TEXT, resp_h TEXT,
          orig_p INTEGER, resp_p INTEGER,
          ja3 TEXT, ja3s TEXT, sni TEXT
        );
    """)
    conn.commit()
    return conn, cur

# conexões globais
conn, cur = connect_db()

def retry_insert(ts, orig_h, resp_h, resp_p, ja3, ja3s, sni, max_tries=10):
    global conn, cur  # <-- precisa vir antes de qualquer uso/atribuição
    for i in range(max_tries):
        try:
            cur.execute(
                "INSERT INTO tls_events(ts, orig_h, resp_h, resp_p, ja3, ja3s, sni) VALUES(?,?,?,?,?,?,?)",
                (int(ts), str(orig_h or ""), str(resp_h or ""), int(resp_p or 0),
                 (ja3 or ""), (ja3s or ""), str(sni or "")),
            )
            conn.commit()
            return
        except sqlite3.OperationalError as e:
            if "locked" in str(e).lower():
                time.sleep(0.1 * (i + 1))
                continue
            log("SQLite OperationalError:", e)
            raise
        except Exception as e:
            log("Insert error:", e)
            raise
    # reconecta e tenta 1x final
    try:
        conn.close()
    except Exception:
        pass
    conn, cur = connect_db()
    cur.execute(
        "INSERT INTO tls_events(ts, orig_h, resp_h, resp_p, ja3, ja3s, sni) VALUES(?,?,?,?,?,?,?)",
        (int(ts), str(orig_h or ""), str(resp_h or ""), int(resp_p or 0),
         (ja3 or ""), (ja3s or ""), str(sni or "")),
    )
    conn.commit()

def parse_ts(val):
    # Zeek: epoch. Suricata: ISO8601 tipo "2025-08-28T14:46:25.553460+0000"
    if isinstance(val, (int, float)):
        return int(val)
    if not val:
        return int(time.time())
    s = str(val)
    # normaliza "+0000" -> "+00:00", "-0300" -> "-03:00"
    m = re.search(r'([+-]\d{2})(\d{2})$', s)
    if m:
        s = s[:m.start()] + f"{m.group(1)}:{m.group(2)}"
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return int(datetime.fromisoformat(s).timestamp())
    except Exception:
        return int(time.time())

def ja3_hash(x):
    # Suricata 7+: {"hash": "...", "string": "..."}; versões antigas: string
    if isinstance(x, dict):
        return x.get("hash")
    return x

def tail_json(path):
    while not os.path.exists(path):
        time.sleep(1)
    log("Ingestor lendo:", path, "→", DB_PATH)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5); continue
            if line.startswith("#"):
                continue
            try:
                rec = json.loads(line.strip())
            except Exception:
                continue

            # Zeek ssl.log em JSON
            if "id.orig_h" in rec and "id.resp_h" in rec:
                ts = parse_ts(rec.get("ts"))
                retry_insert(ts,
                             rec.get("id.orig_h"), rec.get("id.resp_h"),
                             rec.get("id.resp_p"), rec.get("ja3"), rec.get("ja3s"),
                             rec.get("server_name"))
                continue

            et = rec.get("event_type")

            # Suricata TLS
            if et == "tls":
                ts  = parse_ts(rec.get("timestamp"))
                tls = rec.get("tls", {})
                retry_insert(ts,
                             rec.get("src_ip"), rec.get("dest_ip"),
                             rec.get("dest_port"),
                             ja3_hash(tls.get("ja3")), ja3_hash(tls.get("ja3s")),
                             tls.get("sni"))
                continue

            # (opcional) HTTP
            # if et == "http":
            #     ts = parse_ts(rec.get("timestamp"))
            #     http = rec.get("http", {})
            #     retry_insert(ts,
            #                  rec.get("src_ip"), rec.get("dest_ip"),
            #                  rec.get("dest_port"), None, None, http.get("hostname"))

if __name__ == "__main__":
    src = EVE_LOG if os.path.exists(EVE_LOG) else SSL_LOG
    try:
        tail_json(src)
    except Exception as e:
        log("Fatal error:", e)
        time.sleep(2)
        sys.exit(1)

