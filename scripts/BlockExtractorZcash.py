#!/usr/bin/env python3
# ============================================================
#  Zcash Block Extractor — Python version
#  Folosire: python3 BlockExtractor.py <start> <end> [output.txt]
#  Exemplu:  python3 BlockExtractor.py 3000000 3000005 blocks.txt
# ============================================================

import subprocess
import sys
import json
from datetime import datetime

# ---- configurare --------------------------------------------
ZCASH_CLI = "./src/zcash-cli"
NETWORK   = "-testnet"
VERBOSITY = 2   # 0=hash only | 1=block info | 2=block+tx detalii

# ---- argumente ----------------------------------------------
if len(sys.argv) < 3:
    print("Folosire: python3 BlockExtractor.py <start> <end> [output.txt]")
    print("Exemplu:  python3 BlockExtractor.py 3000000 3000005 blocks.txt")
    sys.exit(1)

START   = int(sys.argv[1])
END     = int(sys.argv[2])
OUTFILE = sys.argv[3] if len(sys.argv) >= 4 else f"blocks_{START}_{END}.txt"

if START > END:
    print(f"EROARE: start ({START}) trebuie sa fie <= end ({END})")
    sys.exit(1)

TOTAL = END - START + 1

# ---- functii helper -----------------------------------------
def run_cli(*args):
    """Ruleaza zcash-cli si returneaza (success, output)."""
    cmd = [ZCASH_CLI, NETWORK] + list(args)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return False, result.stderr.strip()
    return True, result.stdout.strip()

def progress(count, total, height):
    pct = count * 100 // total
    bar = "#" * (pct // 5) + "-" * (20 - pct // 5)
    print(f"\r[{bar}] {pct:3d}%  bloc {count}/{total}  height={height}   ",
          end="", flush=True)

# ---- header fisier ------------------------------------------
errors = 0

with open(OUTFILE, "w", encoding="utf-8") as f:
    f.write("=" * 64 + "\n")
    f.write("  ZCASH BLOCK EXPORT — TESTNET\n")
    f.write(f"  Blocuri: {START} -> {END}  (total: {TOTAL})\n")
    f.write(f"  Generat: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    f.write("=" * 64 + "\n\n")

# ---- loop principal -----------------------------------------
    for count, height in enumerate(range(START, END + 1), start=1):
        progress(count, TOTAL, height)

        # 1. obtine hash
        ok, hash_or_err = run_cli("getblockhash", str(height))
        if not ok:
            print(f"\n  !! EROARE getblockhash {height}: {hash_or_err}")
            f.write(f"[EROARE] height={height} getblockhash: {hash_or_err}\n\n")
            errors += 1
            continue

        block_hash = hash_or_err

        # 2. obtine bloc complet
        ok, block_or_err = run_cli("getblock", block_hash, str(VERBOSITY))
        if not ok:
            print(f"\n  !! EROARE getblock {block_hash}: {block_or_err}")
            f.write(f"[EROARE] height={height} hash={block_hash} getblock: {block_or_err}\n\n")
            errors += 1
            continue

        # 3. scrie in fisier
        f.write("-" * 64 + "\n")
        f.write(f"  BLOC HEIGHT : {height}\n")
        f.write(f"  HASH        : {block_hash}\n")
        f.write("-" * 64 + "\n")
        f.write(block_or_err)
        f.write("\n\n")

# ---- sumar --------------------------------------------------
print()  # newline dupa progress bar
print()

summary_lines = [
    "=" * 64,
    "  SUMAR EXPORT",
    f"  Blocuri procesate : {TOTAL}",
    f"  Erori             : {errors}",
    f"  Fisier output     : {OUTFILE}",
    "=" * 64,
]

with open(OUTFILE, "a", encoding="utf-8") as f:
    f.write("\n".join(summary_lines) + "\n")

for line in summary_lines:
    print(line)

print(f"\n✓ Gata! Rezultatele sunt in: {OUTFILE}")
