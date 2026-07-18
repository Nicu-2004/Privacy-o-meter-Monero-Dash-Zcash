#!/usr/bin/env python3
# ============================================================
#  Zcash TX Extractor — Python version
#  Citeste un fisier exportat de BlockExtractor.py,
#  extrage toate txid-urile si salveaza detaliile complete.
#
#  Folosire: python3 TxExtractor.py <blocks.txt> [output.txt]
#  Exemplu:  python3 TxExtractor.py ExtractedBlocks.txt Transactions.txt
# ============================================================

import subprocess
import sys
import json
import re
from datetime import datetime

# ---- configurare --------------------------------------------
ZCASH_CLI = "./src/zcash-cli"
NETWORK   = "-testnet"

# ---- argumente ----------------------------------------------
if len(sys.argv) < 2:
    print("Folosire: python3 TxExtractor.py <blocks_file.txt> [output.txt]")
    print("Exemplu:  python3 TxExtractor.py ExtractedBlocks.txt Transactions.txt")
    sys.exit(1)

BLOCKS_FILE = sys.argv[1]
OUTFILE     = sys.argv[2] if len(sys.argv) >= 3 else "Transactions.txt"

# ---- functii helper -----------------------------------------
def run_cli(*args):
    cmd = [ZCASH_CLI, NETWORK] + list(args)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return False, result.stderr.strip()
    return True, result.stdout.strip()

def progress(count, total, txid_short):
    if total == 0:
        return
    pct = count * 100 // total
    bar = "#" * (pct // 5) + "-" * (20 - pct // 5)
    print(f"\r[{bar}] {pct:3d}%  tx {count}/{total}  {txid_short}...   ",
          end="", flush=True)

# ---- citire txid-uri din fisierul de blocuri ----------------
print(f"[*] Citesc blocurile din: {BLOCKS_FILE}")

try:
    with open(BLOCKS_FILE, "r", encoding="utf-8") as f:
        content = f.read()
except FileNotFoundError:
    print(f"EROARE: Fisierul '{BLOCKS_FILE}' nu a fost gasit.")
    sys.exit(1)

# Extrage toate blocurile JSON din fisier
# Cautam pattern-ul "txid": "..." in interiorul JSON-urilor
txid_pattern = re.compile(r'"txid"\s*:\s*"([a-f0-9]{64})"')
all_txids_raw = txid_pattern.findall(content)

# Deduplica pastrând ordinea
seen = set()
all_txids = []
for txid in all_txids_raw:
    if txid not in seen:
        seen.add(txid)
        all_txids.append(txid)

# Extrage si block heights pentru context
# Citim blocurile parsand sectiunile din fisier
block_sections = re.split(r'-{40,}', content)
txid_to_height = {}
current_height = None
for section in block_sections:
    height_match = re.search(r'BLOC HEIGHT\s*:\s*(\d+)', section)
    if height_match:
        current_height = height_match.group(1)
    # cauta txid-uri in aceasta sectiune
    for txid in txid_pattern.findall(section):
        if txid not in txid_to_height:
            txid_to_height[txid] = current_height

TOTAL = len(all_txids)
print(f"[*] Gasit {TOTAL} tranzactii unice.")

if TOTAL == 0:
    print("Nu am gasit niciun txid in fisier. Verifica formatul fisierului.")
    sys.exit(1)

# ---- header fisier output -----------------------------------
errors = 0

with open(OUTFILE, "w", encoding="utf-8") as f:
    f.write("=" * 64 + "\n")
    f.write("  ZCASH TRANSACTION EXPORT — TESTNET\n")
    f.write(f"  Sursa blocuri : {BLOCKS_FILE}\n")
    f.write(f"  Tranzactii   : {TOTAL}\n")
    f.write(f"  Generat      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    f.write("=" * 64 + "\n\n")

# ---- loop principal -----------------------------------------
    for count, txid in enumerate(all_txids, start=1):
        progress(count, TOTAL, txid[:16])

        ok, tx_or_err = run_cli("getrawtransaction", txid, "1")
        if not ok:
            print(f"\n  !! EROARE getrawtransaction {txid}: {tx_or_err}")
            f.write(f"[EROARE] txid={txid}: {tx_or_err}\n\n")
            errors += 1
            continue

        height_info = txid_to_height.get(txid, "?")

        f.write("-" * 64 + "\n")
        f.write(f"  TXID         : {txid}\n")
        f.write(f"  BLOC HEIGHT  : {height_info}\n")
        f.write("-" * 64 + "\n")
        f.write(tx_or_err)
        f.write("\n\n")

# ---- sumar --------------------------------------------------
print()
print()

summary_lines = [
    "=" * 64,
    "  SUMAR EXPORT TRANZACTII",
    f"  Total txid-uri  : {TOTAL}",
    f"  Procesate ok    : {TOTAL - errors}",
    f"  Erori           : {errors}",
    f"  Fisier output   : {OUTFILE}",
    "=" * 64,
]

with open(OUTFILE, "a", encoding="utf-8") as f:
    f.write("\n".join(summary_lines) + "\n")

for line in summary_lines:
    print(line)

print(f"\n✓ Gata! Tranzactiile sunt in: {OUTFILE}")
