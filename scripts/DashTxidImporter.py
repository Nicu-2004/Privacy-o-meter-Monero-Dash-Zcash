#!/usr/bin/env python3
"""
Dash Non-Coinbase TXID Extractor -> SQLite DB
Folosire: python3 DashTxidImporter.py [dash.db]
Extrage txid-uri non-coinbase direct din nodul Dash via CLI.
"""

import subprocess, sqlite3, json, sys
from datetime import datetime

DB_FILE   = sys.argv[1] if len(sys.argv) >= 2 else "dash.db"
DASH_CLI  = "./dash-cli"
NETWORK   = "-testnet"
N_BLOCKS  = 500   # cate blocuri recente sa scaneze

def cli(*args):
    result = subprocess.run([DASH_CLI, NETWORK] + list(args), capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        return None
    return result.stdout.strip()

# Init DB
con = sqlite3.connect(DB_FILE)
con.execute("""
    CREATE TABLE IF NOT EXISTS transactions (
        txid         TEXT PRIMARY KEY,
        coin         TEXT NOT NULL DEFAULT 'dash',
        block_height INTEGER,
        imported_at  TEXT NOT NULL
    )
""")
con.commit()
print(f"[*] DB: {DB_FILE}")

# Ia blocul curent
blockcount = cli("getblockcount")
if not blockcount:
    print("EROARE: Nu pot citi blockcount. Asigura-te ca dashd ruleaza.")
    sys.exit(1)

max_block = int(blockcount)
start_block = max(1, max_block - N_BLOCKS)
print(f"[*] Scanare blocuri {start_block} -> {max_block} ({N_BLOCKS} blocuri)")

now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
saved = skipped = coinbase = errors = 0

for height in range(start_block, max_block + 1):
    bhash = cli("getblockhash", str(height))
    if not bhash:
        errors += 1
        continue

    block_raw = cli("getblock", bhash, "1")
    if not block_raw:
        errors += 1
        continue

    try:
        block = json.loads(block_raw)
    except:
        errors += 1
        continue

    txids = block.get("tx", [])
    if len(txids) <= 1:
        coinbase += 1
        continue

    # Sarim primul (coinbase)
    for txid in txids[1:]:
        # Verificam ca e tip 0 (standard)
        tx_raw = cli("getrawtransaction", txid, "1")
        if not tx_raw:
            errors += 1
            continue
        try:
            tx = json.loads(tx_raw)
            if tx.get("type", 0) != 0:
                continue
        except:
            errors += 1
            continue

        con.execute(
            "INSERT OR IGNORE INTO transactions (txid, coin, block_height, imported_at) VALUES (?, 'dash', ?, ?)",
            (txid, height, now)
        )
        if con.execute("SELECT changes()").fetchone()[0] > 0:
            saved += 1
        else:
            skipped += 1

    if saved % 100 == 0 and saved > 0:
        con.commit()
        print(f"  ... {height}/{max_block} — salvate: {saved}")

con.commit()
con.close()

print(f"\n{'='*50}")
print(f"  Salvate non-coinbase : {saved}")
print(f"  Blocuri doar-coinbase: {coinbase}")
print(f"  Duplicate ignorate   : {skipped}")
print(f"  Erori                : {errors}")
print(f"  DB                   : {DB_FILE}")
print(f"{'='*50}")
