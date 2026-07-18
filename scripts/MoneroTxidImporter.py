#!/usr/bin/env python3
"""
Monero Non-Coinbase TXID Extractor → SQLite DB
Citeste JSON-ul generat de BlockExtractor.py si salveaza txid-urile non-coinbase in DB.

Folosire: python3 MoneroTxidImporter.py <blocks.json> [monero.db]
Exemplu:  python3 MoneroTxidImporter.py monero_blocks.json monero.db
"""

import json
import sys
import sqlite3
from datetime import datetime

if len(sys.argv) < 2:
    print("Folosire: python3 MoneroTxidImporter.py <blocks.json> [monero.db]")
    sys.exit(1)

INPUT_FILE = sys.argv[1]
DB_FILE    = sys.argv[2] if len(sys.argv) >= 3 else "monero.db"

# ── Initializare DB ──────────────────────────────────────────
con = sqlite3.connect(DB_FILE)
con.execute("""
    CREATE TABLE IF NOT EXISTS transactions (
        txid         TEXT PRIMARY KEY,
        coin         TEXT NOT NULL DEFAULT 'monero',
        block_height INTEGER,
        imported_at  TEXT NOT NULL
    )
""")
con.commit()
print(f"[*] DB initializat: {DB_FILE}")

# ── Citire JSON ───────────────────────────────────────────────
print(f"[*] Citire: {INPUT_FILE}")
try:
    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
except FileNotFoundError:
    print(f"EROARE: Fisierul '{INPUT_FILE}' nu a fost gasit.")
    sys.exit(1)
except json.JSONDecodeError as e:
    print(f"EROARE JSON: {e}")
    sys.exit(1)

blocks = data.get("blocks", [])
print(f"[*] Blocuri gasite: {len(blocks)}")

# ── Import ────────────────────────────────────────────────────
now      = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
saved    = 0
skipped  = 0
coinbase = 0

for block in blocks:
    height = block.get("height", 0)
    for tx in block.get("transactions", []):
        if tx.get("type") == "coinbase":
            coinbase += 1
            continue

        txid = tx.get("hash")
        if not txid:
            continue

        try:
            con.execute(
                "INSERT OR IGNORE INTO transactions (txid, coin, block_height, imported_at) VALUES (?, 'monero', ?, ?)",
                (txid, height, now)
            )
            if con.execute("SELECT changes()").fetchone()[0] > 0:
                saved += 1
            else:
                skipped += 1
        except sqlite3.Error as e:
            print(f"DB EROARE {txid}: {e}")

    if saved % 500 == 0 and saved > 0:
        con.commit()

con.commit()
con.close()

print(f"\n{'='*50}")
print(f"  Salvate non-coinbase : {saved}")
print(f"  Coinbase sarite      : {coinbase}")
print(f"  Duplicate ignorate   : {skipped}")
print(f"  DB                   : {DB_FILE}")
print(f"{'='*50}")
print(f"\nVerifica: python3 -c \"import sqlite3; c=sqlite3.connect('{DB_FILE}'); print(c.execute('SELECT COUNT(*) FROM transactions').fetchone())\"")
