#!/usr/bin/env python3
"""
Monero Stagenet - Extractor de tranzactii intre doua blocuri
Utilizare: python3 monero_block_extractor.py <block_mic> <block_mare> [--output fisier.json]
"""

import sys
import json
import argparse
import requests
from datetime import datetime, timezone

# Configurare nod RPC (monero-wallet-rpc sau monerod)
DAEMON_RPC_URL = "http://127.0.0.1:38081/json_rpc"   # stagenet monerod default
DAEMON_HEADERS = {"Content-Type": "application/json"}


def rpc_call(method: str, params: dict = None) -> dict:
    """Trimite un apel JSON-RPC catre monerod."""
    payload = {
        "jsonrpc": "2.0",
        "id": "0",
        "method": method,
        "params": params or {},
    }
    try:
        resp = requests.post(DAEMON_RPC_URL, headers=DAEMON_HEADERS, json=payload, timeout=60)
        resp.raise_for_status()
    except requests.exceptions.ConnectionError:
        print(f"[EROARE] Nu pot conecta la nodul Monero la {DAEMON_RPC_URL}")
        print("  Asigura-te ca monerod ruleaza cu --stagenet si RPC pornit.")
        sys.exit(1)
    except requests.exceptions.HTTPError as e:
        print(f"[EROARE] HTTP {e.response.status_code}: {e}")
        sys.exit(1)

    data = resp.json()
    if "error" in data:
        raise RuntimeError(f"RPC error: {data['error']}")
    return data.get("result", {})


def get_block_info(height: int) -> dict:
    """Returneaza informatii complete despre un bloc la o anumita inaltime."""
    result = rpc_call("get_block", {"height": height})

    block_header = result.get("block_header", {})
    block_json_str = result.get("json", "{}")

    try:
        block_data = json.loads(block_json_str)
    except json.JSONDecodeError:
        block_data = {}

    # Timestamp human-readable
    ts = block_header.get("timestamp", 0)
    ts_human = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts else "N/A"

    transactions = []

    # Tranzactia miner (coinbase) - tx_hashes[0] de obicei e miner_tx
    miner_tx = block_data.get("miner_tx", {})
    if miner_tx:
        miner_entry = parse_miner_tx(miner_tx, block_header.get("reward", 0))
        transactions.append(miner_entry)

    # Tranzactii normale
    tx_hashes = block_data.get("tx_hashes", [])
    if tx_hashes:
        print(f"  Block {height}: {len(tx_hashes)} tranzactii normale, se preiau detaliile...")
        tx_details = get_transactions(tx_hashes)
        transactions.extend(tx_details)

    return {
        "height": height,
        "hash": block_header.get("hash", ""),
        "timestamp_unix": ts,
        "timestamp_utc": ts_human,
        "difficulty": block_header.get("difficulty", 0),
        "reward": block_header.get("reward", 0),
        "reward_xmr": block_header.get("reward", 0) / 1e12,
        "size": block_header.get("block_size", 0),
        "weight": block_header.get("block_weight", 0),
        "num_txs": block_header.get("num_txes", 0),
        "nonce": block_header.get("nonce", 0),
        "miner_tx_hash": block_header.get("miner_tx_hash", ""),
        "prev_hash": block_header.get("prev_hash", ""),
        "tx_hashes": tx_hashes,
        "transactions": transactions,
    }


def parse_miner_tx(miner_tx: dict, reward: int) -> dict:
    """Parseaza tranzactia coinbase (miner reward)."""
    vout = miner_tx.get("vout", [])
    outputs = []
    for o in vout:
        outputs.append({
            "amount": o.get("amount", 0),
            "amount_xmr": o.get("amount", 0) / 1e12,
            "key": o.get("target", {}).get("key", ""),
            "tagged_key": o.get("target", {}).get("tagged_key", {}),
        })

    return {
        "type": "coinbase",
        "hash": "",
        "version": miner_tx.get("version", 0),
        "unlock_time": miner_tx.get("unlock_time", 0),
        "vin": miner_tx.get("vin", []),
        "vout": outputs,
        "total_output_xmr": reward / 1e12,
        "fee_xmr": 0,
        "ring_size": 0,
        "extra": miner_tx.get("extra", []),
    }


def get_transactions(tx_hashes: list) -> list:
    """Preia detalii complete pentru o lista de hash-uri de tranzactii."""
    if not tx_hashes:
        return []

    # Apelam /get_transactions (endpoint HTTP direct, nu JSON-RPC)
    base_url = DAEMON_RPC_URL.replace("/json_rpc", "")
    url = f"{base_url}/get_transactions"

    payload = {
        "txs_hashes": tx_hashes,
        "decode_as_json": True,
        "prune": False,
    }

    try:
        resp = requests.post(url, headers=DAEMON_HEADERS, json=payload, timeout=120)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        print(f"  [AVERTISMENT] Nu am putut prelua tranzactiile: {e}")
        return [{"hash": h, "error": str(e)} for h in tx_hashes]

    txs_raw = data.get("txs", [])
    results = []

    for tx_raw in txs_raw:
        tx_hash = tx_raw.get("tx_hash", "")
        as_json_str = tx_raw.get("as_json", "{}")

        try:
            tx_data = json.loads(as_json_str)
        except json.JSONDecodeError:
            tx_data = {}

        entry = parse_transaction(tx_hash, tx_raw, tx_data)
        results.append(entry)

    return results


def parse_transaction(tx_hash: str, tx_raw: dict, tx_data: dict) -> dict:
    """Parseaza o tranzactie normala si extrage toate campurile relevante."""
    # Inputs (ring signatures / key images)
    vin = tx_data.get("vin", [])
    inputs = []
    for inp in vin:
        key = inp.get("key", {})
        inputs.append({
            "key_image": key.get("k_image", ""),
            "ring_members_offsets": key.get("key_offsets", []),
            "ring_size": len(key.get("key_offsets", [])),
        })

    # Outputs (stealth addresses / one-time keys)
    vout = tx_data.get("vout", [])
    outputs = []
    for o in vout:
        target = o.get("target", {})
        outputs.append({
            "amount": o.get("amount", 0),  # 0 pentru RingCT (suma e ascunsa)
            "stealth_key": target.get("key", ""),
            "tagged_key": target.get("tagged_key", {}),
        })

    # RingCT (confidential transactions)
    rct_signatures = tx_data.get("rct_signatures", {})
    rctsig_prunable = tx_data.get("rctsig_prunable", {})

    fee_raw = rct_signatures.get("txnFee", 0)

    # Extra field (public key, payment ID, etc.)
    extra_bytes = tx_data.get("extra", [])
    extra_info = parse_extra(extra_bytes)

    return {
        "type": "normal",
        "hash": tx_hash,
        "version": tx_data.get("version", 0),
        "unlock_time": tx_data.get("unlock_time", 0),
        "inputs_count": len(inputs),
        "outputs_count": len(outputs),
        "inputs": inputs,
        "outputs": outputs,
        "fee_atomic": fee_raw,
        "fee_xmr": fee_raw / 1e12,
        "ring_size": inputs[0]["ring_size"] if inputs else 0,
        "rct_type": rct_signatures.get("type", "N/A"),
        "extra_bytes": extra_bytes,
        "extra_parsed": extra_info,
        "size_bytes": tx_raw.get("block_size", tx_raw.get("size", 0)),
        "in_pool": tx_raw.get("in_pool", False),
        "double_spend_seen": tx_raw.get("double_spend_seen", False),
        "confirmations": tx_raw.get("confirmations", 0),
        "block_height": tx_raw.get("block_height", 0),
        "block_timestamp": tx_raw.get("block_timestamp", 0),
        # Bulletproofs/Bulletproofs+ range proof count
        "bulletproofs_count": len(rctsig_prunable.get("bp", [])),
        "bulletproofs_plus_count": len(rctsig_prunable.get("bpp", [])),
    }


def parse_extra(extra_bytes: list) -> dict:
    """
    Parseaza campul 'extra' al tranzactiei.
    Tags: 0x01 = public key (32 bytes), 0x02 = nonce (payment ID), 0x04 = merge mining
    """
    info = {"tx_public_key": "", "payment_id_encrypted": "", "payment_id_plain": "", "extra_nonce": ""}
    if not extra_bytes:
        return info

    i = 0
    while i < len(extra_bytes):
        tag = extra_bytes[i]
        i += 1
        if tag == 0x01:  # TX public key (32 bytes)
            if i + 32 <= len(extra_bytes):
                key_bytes = extra_bytes[i:i+32]
                info["tx_public_key"] = bytes(key_bytes).hex()
                i += 32
        elif tag == 0x02:  # Nonce
            if i < len(extra_bytes):
                length = extra_bytes[i]
                i += 1
                if i + length <= len(extra_bytes):
                    nonce = extra_bytes[i:i+length]
                    nonce_hex = bytes(nonce).hex()
                    info["extra_nonce"] = nonce_hex
                    # Payment ID: 8 bytes encrypted (0x09) sau 32 bytes plain (0x00)
                    if length == 9 and nonce[0] == 0x09:
                        info["payment_id_encrypted"] = bytes(nonce[1:]).hex()
                    elif length == 33 and nonce[0] == 0x00:
                        info["payment_id_plain"] = bytes(nonce[1:]).hex()
                    i += length
        else:
            # Tag necunoscut - oprim parsarea
            break

    return info


def get_chain_info() -> dict:
    """Returneaza informatii generale despre blockchain."""
    return rpc_call("get_info")


def main():
    global DAEMON_RPC_URL
    parser = argparse.ArgumentParser(
        description="Extrage tranzactii Monero intre doua blocuri",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemple:
  python3 monero_block_extractor.py 100 200
  python3 monero_block_extractor.py 100 200 --output rezultate.json
  python3 monero_block_extractor.py 100 200 --rpc http://127.0.0.1:38081/json_rpc
        """
    )
    parser.add_argument("block_start", type=int, help="Blocul de start (inclusiv)")
    parser.add_argument("block_end", type=int, help="Blocul de sfarsit (inclusiv)")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Fisier output JSON (default: monero_blocks_<start>_<end>.json)")
    parser.add_argument("--rpc", type=str, default=DAEMON_RPC_URL,
                        help=f"URL RPC monerod (default: {DAEMON_RPC_URL})")
    parser.add_argument("--pretty", action="store_true", default=True,
                        help="JSON formatat frumos (default: True)")

    args = parser.parse_args()

    DAEMON_RPC_URL = args.rpc

    if args.block_start > args.block_end:
        print("[EROARE] block_start trebuie sa fie <= block_end")
        sys.exit(1)

    output_file = args.output or f"monero_blocks_{args.block_start}_{args.block_end}.json"

    print("=" * 60)
    print("  Monero Stagenet - Extractor de Tranzactii")
    print("=" * 60)
    print(f"  Interval blocuri : {args.block_start} -> {args.block_end}")
    print(f"  Total blocuri    : {args.block_end - args.block_start + 1}")
    print(f"  Nod RPC          : {DAEMON_RPC_URL}")
    print(f"  Output           : {output_file}")
    print("=" * 60)

    # Verifica conexiunea si info blockchain
    print("\n[1/3] Verificare conexiune nod...")
    try:
        chain_info = get_chain_info()
        current_height = chain_info.get("height", 0)
        net = chain_info.get("nettype", "unknown")
        print(f"  Retea: {net.upper()}")
        print(f"  Inaltime curenta blockchain: {current_height}")
        print(f"  Top hash: {chain_info.get('top_block_hash', 'N/A')[:20]}...")
    except Exception as e:
        print(f"[EROARE] {e}")
        sys.exit(1)

    if args.block_end >= current_height:
        print(f"[AVERTISMENT] block_end ({args.block_end}) >= inaltime curenta ({current_height})")
        print(f"  Se ajusteaza block_end la {current_height - 1}")
        args.block_end = current_height - 1

    # Extrage blocurile
    print(f"\n[2/3] Extragere date pentru {args.block_end - args.block_start + 1} blocuri...")
    all_blocks = []
    total_txs = 0
    errors = []

    for height in range(args.block_start, args.block_end + 1):
        pct = (height - args.block_start + 1) / (args.block_end - args.block_start + 1) * 100
        print(f"  [{pct:5.1f}%] Bloc {height}...", end=" ", flush=True)

        try:
            block_info = get_block_info(height)
            tx_count = len(block_info["transactions"])
            total_txs += tx_count
            all_blocks.append(block_info)
            print(f"OK  ({tx_count} tranzactii)")
        except Exception as e:
            print(f"EROARE: {e}")
            errors.append({"height": height, "error": str(e)})

    # Statistici sumar
    print(f"\n[3/3] Salvare in {output_file}...")

    summary = {
        "extractor": "monero_block_extractor.py",
        "network": net,
        "extracted_at_utc": datetime.now(tz=timezone.utc).isoformat(),
        "block_start": args.block_start,
        "block_end": args.block_end,
        "blocks_extracted": len(all_blocks),
        "blocks_errors": len(errors),
        "total_transactions": total_txs,
        "errors": errors,
    }

    output_data = {
        "summary": summary,
        "blocks": all_blocks,
    }

    indent = 2 if args.pretty else None
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=indent, ensure_ascii=False)

    file_size = __import__("os").path.getsize(output_file)
    print(f"\n{'=' * 60}")
    print(f"  GATA!")
    print(f"  Blocuri extrase  : {len(all_blocks)}")
    print(f"  Erori            : {len(errors)}")
    print(f"  Total tranzactii : {total_txs}")
    print(f"  Fisier output    : {output_file} ({file_size / 1024:.1f} KB)")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
