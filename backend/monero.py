#!/usr/bin/env python3
"""
Privacy-O-Meter Monero — Flask API
Folosire:
  monerod --stagenet --rpc-bind-port 38081 --detach
  python3 app.py
"""


from flask import Flask, jsonify, Response
from flask_cors import CORS
import sqlite3
import json
import math
import heapq
import html as html_lib
import random as rnd
import requests

app = Flask(__name__)
CORS(app)

DB_PATH = "monero.db"
RPC_URL = "http://127.0.0.1:38081/json_rpc"
GET_TX_URL = "http://127.0.0.1:38081/get_transactions"
GET_OUTS_URL = "http://127.0.0.1:38081/get_outs"

ATOMIC_PER_XMR = 1_000_000_000_000

# Parametri A*
ASTAR_MAX_DEPTH = 4
RING_STANDARD = 16
WEAK_OPACITY = 0.15

RCT_TYPES = {
    0: "RCTTypeNull (fara RingCT)",
    1: "RCTTypeFull (deprecat)",
    2: "RCTTypeSimple (deprecat)",
    3: "RCTTypeBulletproof",
    4: "RCTTypeBulletproof2",
    5: "RCTTypeCLSAG",
    6: "RCTTypeBulletproofPlus",
}


BIBLIOGRAPHY = {
    "kumar2017": {
        "ref": "Kumar et al. (2017)",
        "title": "A Traceability Analysis of Monero's Blockchain",
        "venue": "ESORICS 2017",
    },
    "miller2017": {
        "ref": "Miller et al. (2017)",
        "title": "An Empirical Analysis of Linkability in the Monero Blockchain",
        "venue": "PoPETs 2018 / arXiv:1704.04299",
    },
    "moser2018": {
        "ref": "Möser et al. (2018)",
        "title": "An Empirical Analysis of Traceability in the Monero Blockchain",
        "venue": "PoPETs 2018",
    },
    "noether2015": {
        "ref": "Noether (2015)",
        "title": "Ring Confidential Transactions (RingCT)",
        "venue": "MRL-0005 / IACR ePrint 2015/1098",
    },
    "bunz2018": {
        "ref": "Bünz et al. (2018)",
        "title": "Bulletproofs: Short Proofs for Confidential Transactions",
        "venue": "IEEE S&P 2018",
    },
    "monero8872": {
        "ref": "monero-project/monero #8872",
        "title": "Bug de selectie a decoy-urilor de ~10 blocuri (binning)",
        "venue": "GitHub issue",
    },
    "wijaya2018": {
        "ref": "Wijaya et al. (2018)",
        "title": "Monero Ring Attack: Recreating Zero Mixin Transaction Effect",
        "venue": "TrustCom 2018",
    },
}

# Cache height -> coinbase txid (evită get_block repetate în timpul A*)
_coinbase_cache = {}


# ── Helpers RPC / DB ─────────────────────────────────────────
def clamp(value, low, high):
    return max(low, min(high, value))


def rpc(method, params=None):
    """Apel JSON-RPC Monero: get_block, get_info etc."""
    try:
        r = requests.post(
            RPC_URL,
            json={"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}},
            timeout=30,
        )
        d = r.json()
        if "error" in d:
            return None, d["error"].get("message", "RPC error")
        return d.get("result"), None
    except Exception as e:
        return None, str(e)


def get_transactions(txs_hashes):
    """Endpoint separat de /json_rpc."""
    try:
        r = requests.post(
            GET_TX_URL,
            json={"txs_hashes": txs_hashes, "decode_as_json": True},
            timeout=30,
        )
        d = r.json()
        if d.get("status") != "OK":
            return None, d.get("status", "Eroare necunoscuta")
        return d, None
    except Exception as e:
        return None, str(e)


def get_outs(global_indices):
    """
    Mapează global output indices → height + txid sursă.
    NU cere reindex; indexul de outputuri RingCT există nativ în daemon.
    amount=0 e corect pentru toate outputurile RingCT moderne.
    Endpoint separat de /json_rpc, ca get_transactions.
    """
    if not global_indices:
        return [], None
    try:
        r = requests.post(
            GET_OUTS_URL,
            json={"outputs": [{"amount": 0, "index": int(i)} for i in global_indices],
                  "get_txid": True},
            timeout=30,
        )
        d = r.json()
        if d.get("status") not in ("OK", None):
            return [], d.get("status", "Eroare get_outs")
        return d.get("outs", []), None
    except Exception as e:
        return [], str(e)


def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


# ── Monero tx parsing ────────────────────────────────────────
def bytes_to_hex(data):
    return "".join(f"{int(x) & 0xff:02x}" for x in data)


def parse_extra(extra):
    """
    Parser simplu pentru tx.extra Monero.

    Taguri relevante:
      0x01 = tx public key, 32 bytes
      0x02 = nonce, include payment id plaintext/encrypted
      0x04 = additional public keys
    """
    parsed = {
        "tx_public_key": "",
        "additional_pubkeys_count": 0,
        "payment_id_plain": "",
        "payment_id_encrypted": "",
        "extra_nonce": "",
        "raw_extra_len": 0,
        "unknown_tags": [],
    }

    if not isinstance(extra, list):
        return parsed

    data = [int(x) & 0xff for x in extra]
    parsed["raw_extra_len"] = len(data)

    i = 0
    while i < len(data):
        tag = data[i]
        i += 1

        # TX_EXTRA_TAG_PUBKEY
        if tag == 0x01:
            if i + 32 <= len(data):
                parsed["tx_public_key"] = bytes_to_hex(data[i:i + 32])
                i += 32
            else:
                break

        # TX_EXTRA_NONCE
        elif tag == 0x02:
            if i >= len(data):
                break
            length = data[i]
            i += 1
            nonce = data[i:i + length]
            i += length

            parsed["extra_nonce"] = bytes_to_hex(nonce)

            if len(nonce) >= 1:
                nonce_tag = nonce[0]
                payload = nonce[1:]

                # TX_EXTRA_NONCE_PAYMENT_ID = 0x00, 32 bytes
                if nonce_tag == 0x00 and len(payload) >= 32:
                    parsed["payment_id_plain"] = bytes_to_hex(payload[:32])

                # TX_EXTRA_NONCE_ENCRYPTED_PAYMENT_ID = 0x01, 8 bytes
                elif nonce_tag == 0x01 and len(payload) >= 8:
                    parsed["payment_id_encrypted"] = bytes_to_hex(payload[:8])

        # TX_EXTRA_MERGE_MINING_TAG, length-prefixed
        elif tag == 0x03:
            if i >= len(data):
                break
            length = data[i]
            i += 1 + length

        # TX_EXTRA_TAG_ADDITIONAL_PUBKEYS
        elif tag == 0x04:
            if i >= len(data):
                break
            count = data[i]
            i += 1
            parsed["additional_pubkeys_count"] = count
            i += 32 * count

        else:
            parsed["unknown_tags"].append(tag)
            # Nu stim lungimea tagului necunoscut, deci ne oprim ca sa nu parsam gresit.
            break

    return parsed


def parse_rpc_tx(txid, tx_raw):
    try:
        tx_decoded = json.loads(tx_raw.get("as_json", "{}"))
    except Exception:
        tx_decoded = {}

    vin = tx_decoded.get("vin", []) or []
    vout = tx_decoded.get("vout", []) or []
    rct = tx_decoded.get("rct_signatures", {}) or {}

    is_coinbase = bool(vin and "gen" in vin[0])

    ring_sizes = []
    key_images = []
    # Păstrăm key_offsets brute per input pentru analiza A* (decodare ulterioară).
    vin_key_offsets = []

    for entry in vin:
        key = entry.get("key", {})
        if not key:
            continue

        offsets = key.get("key_offsets", []) or []
        ring_sizes.append(len(offsets))
        vin_key_offsets.append(offsets)

        k_image = key.get("k_image")
        if k_image:
            key_images.append(k_image)

    ring_size = min(ring_sizes) if ring_sizes else 0
    ring_size_max = max(ring_sizes) if ring_sizes else 0

    rct_type = int(rct.get("type", 0) or 0) if rct else 0
    fee_atomic = int(rct.get("txnFee", 0) or 0) if rct else 0

    # In unele versiuni, Bulletproofs+ apare in rctsig_prunable.bulletproofs_plus,
    # iar Bulletproofs clasic in rctsig_prunable.bulletproofs.
    rct_prunable = tx_decoded.get("rctsig_prunable", {}) or {}
    bp_plus = len(rct_prunable.get("bulletproofs_plus", []) or [])
    bp = len(rct_prunable.get("bulletproofs", []) or [])

    # Fallback pentru formate mai vechi.
    if bp == 0 and rct:
        bp = len((rct.get("p", {}) or {}).get("bulletproofs", []) or [])

    extra_parsed = parse_extra(tx_decoded.get("extra", []))

    return {
        "hash": txid,
        "version": tx_decoded.get("version", 2),
        "unlock_time": int(tx_decoded.get("unlock_time", 0) or 0),
        "inputs_count": len(vin),
        "outputs_count": len(vout),
        "ring_size": ring_size,
        "ring_size_min": ring_size,
        "ring_size_max": ring_size_max,
        "ring_sizes": ring_sizes,
        "vin_key_offsets": vin_key_offsets,
        "key_images_count": len(key_images),
        "unique_key_images_count": len(set(key_images)),
        "fee_atomic": fee_atomic,
        "rct_type": rct_type,
        "bulletproofs_count": bp,
        "bulletproofs_plus_count": bp_plus,
        "block_height": tx_raw.get("block_height"),
        "block_timestamp": tx_raw.get("block_timestamp"),
        "confirmations": tx_raw.get("confirmations", 0),
        "size_bytes": len(tx_raw.get("as_hex", "")) // 2,
        "double_spend_seen": tx_raw.get("double_spend_seen", False),
        "extra_parsed": extra_parsed,
        "is_coinbase": is_coinbase,
    }


# ── Scoring Engine Monero (NESCHIMBAT) ───────────────────────
def calculate_score(tx):
    """
    Scor unic de confidentialitate 0-100.

    Model: pornim de la 100 (privacy ideal pentru o tranzactie Monero moderna,
    perfect formata) si SCADEM penalizari pentru fiecare slabiciune sau atac
    documentat in literatura. Factorii moderni absenti (RingCT, Bulletproofs,
    ring mare) produc penalizari mari; fingerprintingul vizibil (payment ID,
    unlock time nestandard, pattern rar) produce penalizari mici/medii.

    Fiecare factor are un "source_key" care trimite la BIBLIOGRAPHY: maparea
    intre euristica/atac si sursa academica. Inlocuieste vechiul split
    protocol(70)/heuristic(30) cu un singur scor justificat din literatura.
    """
    breakdown = []
    warnings = []

    ring_size = int(tx.get("ring_size", 0) or 0)
    ring_sizes = tx.get("ring_sizes", []) or []
    rct_type = int(tx.get("rct_type", 0) or 0)
    bp_plus = int(tx.get("bulletproofs_plus_count", 0) or 0)
    bp = int(tx.get("bulletproofs_count", 0) or 0)
    inputs = int(tx.get("inputs_count", 0) or 0)
    outputs = int(tx.get("outputs_count", 0) or 0)
    unlock = int(tx.get("unlock_time", 0) or 0)
    fee_atomic = int(tx.get("fee_atomic", 0) or 0)
    size_bytes = int(tx.get("size_bytes", 0) or 0)
    extra = tx.get("extra_parsed", {}) or {}

    pid_enc = extra.get("payment_id_encrypted", "")
    pid_plain = extra.get("payment_id_plain", "")

    if tx.get("is_coinbase"):
        return {
            "score": 0,
            "label": "CRITIC",
            "color": "red",
            "breakdown": [{
                "factor": "Tip tranzactie",
                "detail": "Coinbase/miner transaction — nu este tranzactie de utilizator pentru scor privacy",
                "points": 0,
                "source_key": None,
                "icon": "🔴",
            }],
            "warnings": ["coinbase transaction"],
            "bibliography": BIBLIOGRAPHY,
        }

    # Pornim de la privacy ideal si scadem penalizari (points <= 0).
    score = 100

    # ── Ring signatures / decoys ─────────────────────────────
    # Atac: deducerea inputului real prin reducerea ring-ului si
    # chain-reaction pe tranzactii 0-mixin (ring size mic = catastrofal).
    if ring_size >= 16:
        pts = 0
        detail = f"Ring size {ring_size} — nivel modern (mandatory ≥16 post-2022), set de decoys robust"
        icon = "🟢"
    elif ring_size >= 11:
        pts = -6
        detail = f"Ring size {ring_size} — vechi (standard 2017-2022), sub nivelul modern de 16"
        icon = "🟡"
    elif ring_size >= 7:
        pts = -14
        detail = f"Ring size {ring_size} — sub standard, set de anonimitate redus"
        icon = "🟠"
    elif ring_size >= 3:
        pts = -28
        detail = f"Ring size {ring_size} — foarte slab, vulnerabil la reducere de ring"
        icon = "🔴"
    else:
        pts = -45
        detail = f"Ring size {ring_size} — fara anonimitate de ring (0-mixin), input real direct vizibil"
        icon = "🔴"

    score += pts
    breakdown.append({
        "factor": "Ring signatures / decoys",
        "detail": detail,
        "points": pts,
        "source_key": "kumar2017",
        "icon": icon,
    })

    # ── RingCT / confidential amounts ────────────────────────
    # Fara RingCT sumele sunt in clar → linkability prin amount matching.
    if rct_type >= 5:
        pts = 0
        detail = f"{RCT_TYPES.get(rct_type, f'RCT tip {rct_type}')} — sume ascunse, format modern (CLSAG+)"
        icon = "🟢"
    elif rct_type >= 3:
        pts = -6
        detail = f"{RCT_TYPES.get(rct_type, f'RCT tip {rct_type}')} — sume ascunse, dar format mai vechi"
        icon = "🟡"
    elif rct_type in (1, 2):
        pts = -18
        detail = f"{RCT_TYPES.get(rct_type, f'RCT tip {rct_type}')} — RingCT deprecat, garantii slabite"
        icon = "🟠"
    else:
        pts = -35
        detail = "Fara RingCT — sumele sunt vizibile in clar, linkability prin amount matching"
        icon = "🔴"

    score += pts
    breakdown.append({
        "factor": "RingCT (sume ascunse)",
        "detail": detail,
        "points": pts,
        "source_key": "noether2015",
        "icon": icon,
    })

    # ── Range proofs / Bulletproofs ──────────────────────────
    # Modernitate criptografica; absenta = tranzactie pre-Bulletproofs.
    if bp_plus > 0 or rct_type >= 6:
        pts = 0
        detail = "Bulletproofs+ — range proofs moderne, compacte"
        icon = "🟢"
    elif bp > 0 or rct_type >= 3:
        pts = -4
        detail = "Bulletproofs clasic — bun, dar mai vechi decat Bulletproofs+"
        icon = "🟡"
    else:
        pts = -10
        detail = "Fara Bulletproofs — range proofs vechi (Borromean), tranzactie pre-2018"
        icon = "🔴"

    score += pts
    breakdown.append({
        "factor": "Range proofs / Bulletproofs",
        "detail": detail,
        "points": pts,
        "source_key": "bunz2018",
        "icon": icon,
    })

    # ── Payment ID ───────────────────────────────────────────
    # Linkability prin payment ID plaintext; Monero le-a si depreciat.
    if pid_plain:
        pts = -15
        detail = "Payment ID plaintext — linkability directa intre plati, deprecat de Monero"
        icon = "🔴"
    elif pid_enc:
        pts = -5
        detail = "Payment ID encrypted — mai bun decat plaintext, dar poate lega plati"
        icon = "🟡"
    else:
        pts = 0
        detail = "Fara payment ID — standard pentru tranzactii moderne (subaddresses)"
        icon = "🟢"

    score += pts
    breakdown.append({
        "factor": "Payment ID",
        "detail": detail,
        "points": pts,
        "source_key": "moser2018",
        "icon": icon,
    })

    # ── Wallet fingerprinting: output pattern ────────────────
    if outputs == 2:
        pts = 0
        detail = "2 outputs — pattern standard Monero modern (destinatar + change)"
        icon = "🟢"
    elif outputs == 1:
        pts = -4
        detail = "1 output — pattern rar, fingerprint de wallet/sweep posibil"
        icon = "🟡"
    elif 3 <= outputs <= 4:
        pts = -2
        detail = f"{outputs} outputs — acceptabil, dar mai distinct decat patternul standard"
        icon = "🟡"
    elif outputs > 4:
        pts = -5
        detail = f"{outputs} outputs — tranzactie neobisnuita, fingerprint de pattern"
        icon = "🟠"
    else:
        pts = 0
        detail = "Fara outputs detectabile"
        icon = "⚪"

    score += pts
    breakdown.append({
        "factor": "Output pattern",
        "detail": detail,
        "points": pts,
        "source_key": "moser2018",
        "icon": icon,
    })

    # ── Wallet fingerprinting: input pattern ─────────────────
    if inputs == 1:
        pts = 0
        detail = "1 input — pattern simplu, fara consolidare vizibila"
        icon = "🟢"
    elif 2 <= inputs <= 4:
        pts = -1
        detail = f"{inputs} inputs — rezonabil, consolidare minora"
        icon = "🟢"
    elif 5 <= inputs <= 10:
        pts = -4
        detail = f"{inputs} inputs — consolidare vizibila, leaga mai multe surse"
        icon = "🟡"
    else:
        pts = -8
        detail = f"{inputs} inputs — consolidare puternica, fingerprint probabil"
        icon = "🔴"

    score += pts
    breakdown.append({
        "factor": "Input pattern",
        "detail": detail,
        "points": pts,
        "source_key": "moser2018",
        "icon": icon,
    })

    # ── Wallet fingerprinting: unlock time ───────────────────
    if unlock == 0:
        pts = 0
        detail = "Unlock time 0 — standard (>99% din tranzactii)"
        icon = "🟢"
    else:
        pts = -10
        detail = f"Unlock time={unlock} — nestandard, fingerprint puternic de wallet/comportament"
        icon = "🔴"

    score += pts
    breakdown.append({
        "factor": "Unlock time",
        "detail": detail,
        "points": pts,
        "source_key": "moser2018",
        "icon": icon,
    })

    # ── Wallet fingerprinting: fee ───────────────────────────
    if fee_atomic <= 0 or size_bytes <= 0:
        pts = 0
        detail = "Fee necalculabil sau zero"
        icon = "⚪"
    else:
        fee_per_byte = fee_atomic / size_bytes
        if fee_per_byte < 5:
            pts = -3
            detail = f"Fee extrem de mic: {fee_per_byte:.2f} atomic/byte — potential neobisnuit"
            icon = "🟡"
        elif fee_per_byte <= 50_000:
            pts = 0
            detail = f"Fee in interval normal: {fee_per_byte:.2f} atomic/byte"
            icon = "🟢"
        elif fee_per_byte <= 250_000:
            pts = -2
            detail = f"Fee ridicat: {fee_per_byte:.2f} atomic/byte — fingerprint slab"
            icon = "🟡"
        else:
            pts = -6
            detail = f"Fee foarte neobisnuit: {fee_per_byte:.2f} atomic/byte — fingerprint de wallet"
            icon = "🔴"

    score += pts
    breakdown.append({
        "factor": "Fee fingerprint",
        "detail": detail,
        "points": pts,
        "source_key": "wijaya2018",
        "icon": icon,
    })

    # ── Ring consistency (inputuri cu ring size diferit) ─────
    if ring_sizes and min(ring_sizes) != max(ring_sizes):
        pts = -4
        detail = f"Ring sizes diferite in aceeasi tranzactie: {ring_sizes} — fingerprint rar"
        icon = "🔴"
        score += pts
        breakdown.append({
            "factor": "Ring consistency",
            "detail": detail,
            "points": pts,
            "source_key": "miller2017",
            "icon": icon,
        })

    # ── Extra field / unknown tags ───────────────────────────
    additional_pubkeys = int(extra.get("additional_pubkeys_count", 0) or 0)
    unknown_tags = extra.get("unknown_tags", []) or []

    if unknown_tags:
        pts = -3
        detail = f"Extra contine taguri necunoscute: {unknown_tags} — fingerprint de software"
        icon = "🟠"
        score += pts
        breakdown.append({
            "factor": "Extra field",
            "detail": detail,
            "points": pts,
            "source_key": "moser2018",
            "icon": icon,
        })
    elif additional_pubkeys > 0:
        pts = -1
        detail = f"Extra include {additional_pubkeys} additional pubkeys — normal pentru multi-dest, dar mai distinct"
        icon = "🟡"
        score += pts
        breakdown.append({
            "factor": "Extra field",
            "detail": detail,
            "points": pts,
            "source_key": "moser2018",
            "icon": icon,
        })

    # ── Marime tranzactie (fingerprint slab) ─────────────────
    if size_bytes > 80_000:
        pts = -4
        detail = f"Tranzactie foarte mare: {size_bytes} bytes — iese in evidenta"
        icon = "🔴"
        score += pts
        breakdown.append({
            "factor": "Marime tranzactie",
            "detail": detail,
            "points": pts,
            "source_key": "moser2018",
            "icon": icon,
        })

    # ── Double spend flag (operational, nu privacy direct) ───
    if tx.get("double_spend_seen"):
        pts = -4
        score += pts
        breakdown.append({
            "factor": "Double spend flag",
            "detail": "double_spend_seen=true — tranzactie suspecta operational",
            "points": pts,
            "source_key": None,
            "icon": "🔴",
        })

    score = clamp(score, 0, 100)

    
    breakdown = [f for f in breakdown if f.get("points", 0) != 0]

    if score >= 70:
        label, color = "BUN", "green"
    elif score >= 40:
        label, color = "MEDIU", "yellow"
    elif score >= 20:
        label, color = "SCAZUT", "orange"
    else:
        label, color = "CRITIC", "red"

    return {
        "score": score,
        "label": label,
        "color": color,
        "breakdown": breakdown,
        "warnings": warnings,
        "bibliography": BIBLIOGRAPHY,
    }



def decode_key_offsets(key_offsets):
    """key_offsets sunt RELATIVE (delta encoding) → indici globali absoluți."""
    absolute = []
    running = 0
    for off in key_offsets:
        running += int(off)
        absolute.append(running)
    return absolute


def get_block_coinbase_txid(height):
    """txid-ul tranzacției coinbase a unui bloc, cu cache."""
    if height is None:
        return None
    if height in _coinbase_cache:
        return _coinbase_cache[height]
    block, err = rpc("get_block", {"height": int(height)})
    miner_txid = None
    if not err and block:
        miner_txid = block.get("miner_tx_hash")
        if not miner_txid:
            try:
                bj = json.loads(block.get("json", "{}"))
                miner_txid = (bj.get("miner_tx", {}) or {}).get("hash")
            except (json.JSONDecodeError, AttributeError):
                miner_txid = None
    _coinbase_cache[height] = miner_txid
    return miner_txid


def is_coinbase_output(out):
    h = out.get("height")
    src_txid = out.get("txid")
    if h is None or not src_txid:
        return False
    return src_txid == get_block_coinbase_txid(h)


def build_ring_members_info(parsed_tx, current_height):
    """
    Pentru fiecare input, construiește ring members cu age_blocks + is_coinbase.
    Folosește vin_key_offsets păstrate la parsare. Un singur get_outs batch.
    Returnează (rings, warnings).
    """
    vin_offsets = parsed_tx.get("vin_key_offsets", []) or []
    rings_offsets = []
    flat = []
    for offsets in vin_offsets:
        if not offsets:
            rings_offsets.append([])
            continue
        absolute = decode_key_offsets(offsets)
        rings_offsets.append(absolute)
        flat.extend(absolute)

    if not flat:
        return [], ["Fără inputuri RingCT cu key_offsets (posibil coinbase)"]

    outs, err = get_outs(flat)
    if err:
        return [], [f"get_outs a eșuat: {err}"]

    idx_to_out = {}
    for idx, out in zip(flat, outs):
        idx_to_out[idx] = out

    rings = []
    for absolute in rings_offsets:
        members = []
        for gidx in absolute:
            out = idx_to_out.get(gidx, {})
            h = out.get("height")
            age = (current_height - h) if (h is not None and current_height) else 0
            members.append({
                "global_index": gidx,
                "height": h,
                "age_blocks": age,
                "is_coinbase": is_coinbase_output(out),
                "src_txid": out.get("txid"),
            })
        rings.append(members)
    return rings, []


DECOY_GAMMA_SHAPE = 19.28
DECOY_GAMMA_SCALE = 1.0 / 1.61

DECOY_BUG_AGE_MIN = 1
DECOY_BUG_AGE_MAX = 10


def _log_gamma_decoy_density(age_blocks):
    """
    Densitatea (nenormalizată) ca un output de vârsta `age_blocks` să fie ales
    ca DECOY de algoritmul standard Monero (log-gamma pe log-vârstă).
    PDF gamma pe x=ln(age): f(x) ∝ x^(k-1) * e^(-x/θ), k=shape, θ=scale.
    Returnează log-densitatea (în spațiul logaritmic, ca să evităm overflow).
    """
    age = max(1.0, float(age_blocks))
    x = math.log(age)
    if x <= 0:
        x = 1e-6
    k = DECOY_GAMMA_SHAPE
    theta = DECOY_GAMMA_SCALE
    return (k - 1.0) * math.log(x) - (x / theta)   # log f(x)


def ring_member_probabilities(members):
    """
    Distribuția de probabilitate ca FIECARE member să fie input-ul REAL,
    ancorată în distribuția reală de decoy selection Monero (log-gamma).

    Construcție (principiată, mărginită):
      1. p_decoy(m) ∝ gamma_density(age)  — probabilitatea de a fi ales ca DECOY,
         normalizată pe ring (sumă 1). Aceasta e exact ce face wallet-ul Monero.
      2. Un member sub-reprezentat ca decoy (p_decoy mic) e mai probabil REAL.
         Definim scorul de real ca surprise = -log(p_decoy): mare când p_decoy
         e mic. Surprise e mărginit natural de gama probabilităților din ring,
         deci NU explodează ca un raport 1/densitate brut.
      3. Ajustări documentate: bug 10-block (×2) și coinbase (×1.4) pe scorul de
         real, înainte de normalizare finală.
    Returnează lista de probabilități (sumă 1).

    ── LIMITĂ CONCEPTUALĂ (citită explicit, fără overclaim) ──────────────────
    Distribuția gamma (shape ~19.28) este construită TOCMAI ca să imite
    distribuția reală de cheltuire, astfel încât input-ul real să fie
    indistingibil de decoys. Real-ul este și el ~gamma. A defini "real =
    outlier față de gamma" (surprise = -log p_decoy) este, riguros, INVERSUL
    designului de indistingibilitate. Formularea bayesiană corectă ar fi
    P(real | age) ∝ P(age | real)·P(real), cu P(age | real) = distribuția
    reală de spend, NU inversul densității de decoy.

    În practică iese rezonabil DOAR pe outputuri foarte tinere (surprise mare,
    aliniat cu newest-output bias — atacul real documentat de Möser et al.
    2018), dar asta e un efect colateral, nu o derivare calibrată.

    De aceea: entropia ringului peste această distribuție este folosită ca o
    STATISTICĂ SUMARĂ A AMBIGUITĂȚII unui ring, NU ca o identificare calibrată
    a inputului real. Toate scorurile rezultate sunt euristice, nu dovezi.
    """
    n = len(members)
    if n == 0:
        return []
    if n == 1:
        return [1.0]

    # 1. p_decoy normalizat pe ring, din log-densități (softmax stabil).
    log_d = [_log_gamma_decoy_density(max(1, m.get("age_blocks", 1))) for m in members]
    mx = max(log_d)
    exp_d = [math.exp(ld - mx) for ld in log_d]   # stabil numeric
    sd = sum(exp_d)
    p_decoy = [e / sd for e in exp_d]

    # 2. surprise = -log(p_decoy): member rar ales ca decoy → scor de real mare.
    eps = 1e-9
    real_score = [-math.log(pd + eps) for pd in p_decoy]

    # 3. ajustări documentate (multiplicative pe scor, mărginite).
    for i, m in enumerate(members):
        age = max(1, int(m.get("age_blocks", 1)))
        if DECOY_BUG_AGE_MIN <= age <= DECOY_BUG_AGE_MAX:
            real_score[i] *= 2.0     # bug 10-block (#8872): mai probabil real
        if m.get("is_coinbase", False):
            real_score[i] *= 1.4     # coinbase rar ca decoy: ușoară amplificare

    total = sum(real_score)
    if total <= 0:
        return [1.0 / n] * n
    return [s / total for s in real_score]


def member_real_likelihood(member, ring=None):
    """
    Verosimilitatea (probabilitatea normalizată în [0,1]) ca un member să fie real,
    în contextul ring-ului său. Folosită pentru a alege suspectul în A*.
    Dacă ring e dat, întoarce probabilitatea exactă din distribuție; altfel o
    aproximare bazată doar pe member (pentru compatibilitate).
    """
    if ring:
        probs = ring_member_probabilities(ring)
        for i, m in enumerate(ring):
            if m is member or m.get("global_index") == member.get("global_index"):
                return probs[i]
        return 0.0
    # Fallback fără context de ring: surprise individual (nemonotonizat).
    age = max(1, int(member.get("age_blocks", 1)))
    score = -_log_gamma_decoy_density(age)
    if DECOY_BUG_AGE_MIN <= age <= DECOY_BUG_AGE_MAX:
        score += math.log(2.0)
    if member.get("is_coinbase", False):
        score += math.log(1.4)
    return score


def ring_entropy(members):
    """
    Entropia Shannon (în biți) a unui ring, peste distribuția de probabilitate
    "a fi real" derivată din distribuția REALĂ de decoy selection Monero.

    Entropie mare  → toți membrii la fel de plauzibili → ambiguitate mare → bun.
    Entropie mică  → un membru iese clar în evidență prin vârstă → trasabil.
    Max teoretic = log2(n) (distribuție uniformă).
    """
    n = len(members)
    if n <= 1:
        return 0.0
    probs = ring_member_probabilities(members)
    return -sum(p * math.log2(p) for p in probs if p > 0)


def normalized_ring_entropy(members):
    n = len(members)
    if n <= 1:
        return 0.0
    h_max = math.log2(n)
    return clamp(ring_entropy(members) / h_max, 0.0, 1.0) if h_max > 0 else 0.0


def dominant_heuristic(members):
    n = len(members)
    if n == 0:
        return "fără ring"
    if n == 1:
        return "ring size 1 (fără ambiguitate)"
    has_cb = any(m.get("is_coinbase") for m in members)
    ages = [m.get("age_blocks", 0) for m in members]
    min_age = min(ages) if ages else 0
    max_age = max(ages) if ages else 0
    if max_age > 0 and (max_age / max(1, min_age)) > 50:
        return "age bias (membru mult mai vechi)"
    if has_cb:
        return "decoy coinbase (rar ca momeală)"
    if min_age <= 2:
        return "timing (cheltuială imediată)"
    if n < RING_STANDARD:
        return f"ring size mic ({n} decoys)"
    return "distribuție echilibrată"


def opacity_heuristic(parsed_tx, rings):
    """Opacitate 0..1 (0=trasabil, 1=opac maxim)."""
    rct_type = int(parsed_tx.get("rct_type", 0) or 0)
    has_bp_plus = int(parsed_tx.get("bulletproofs_plus_count", 0) or 0) > 0

    if rings:
        ent_vals = [normalized_ring_entropy(r) for r in rings if len(r) > 0]
        h_entropy = sum(ent_vals) / len(ent_vals) if ent_vals else 0.0
        ring_size = max((len(r) for r in rings), default=0)
    else:
        h_entropy = 0.0
        ring_size = 0

    rct_map = {6: 1.0, 5: 0.85, 4: 0.70, 3: 0.50, 0: 0.05}
    h_rct = rct_map.get(rct_type, 0.4)
    h_ring = clamp(ring_size / RING_STANDARD, 0.0, 1.0)
    h_bp = 1.0 if has_bp_plus else 0.7

    min_age = 10 ** 9
    for r in rings:
        for m in r:
            min_age = min(min_age, m.get("age_blocks", 10 ** 9))
    h_timing = 0.4 if min_age <= 2 else 1.0

    h = (0.40 * h_entropy + 0.25 * h_rct + 0.15 * h_ring
         + 0.10 * h_bp + 0.10 * h_timing)

    return {
        "opacity": round(clamp(h, 0.0, 1.0), 4),
        "h_entropy": round(h_entropy, 4),
        "ring_size": ring_size,
        "rct_type": rct_type,
        "min_age": min_age if min_age != 10 ** 9 else None,
    }


def short_txid(txid):
    if not txid or len(txid) < 12:
        return txid or "?"
    return f"{txid[:6]}…{txid[-4:]}"


def fetch_parsed(txid, current_height):
    """Helper: get_transactions + parse pentru un singur txid."""
    res, err = get_transactions([txid])
    if err or not res:
        return None
    txs = res.get("txs", [])
    if not txs:
        return None
    return parse_rpc_tx(txid, txs[0])


def is_coinbase_tx(parsed_tx):
    """O tranzacție e coinbase dacă a fost parsată cu flag-ul is_coinbase
    (vin[0] conține 'gen') sau dacă are ring 0 + RCTTypeNull (semnătura minării)."""
    if parsed_tx.get("is_coinbase"):
        return True
    return (int(parsed_tx.get("ring_size", 0) or 0) == 0
            and int(parsed_tx.get("rct_type", 0) or 0) == 0)



COST_MIN_HOP = 0.0  # fallback sigur (0 = admisibilitate trivial garantată)


def edge_cost_bits(ring_members):
    """
    C2: costul unui hop = entropia Shannon (în biți) a ring-ului din care provine
    member-ul ales. Reutilizează ring_entropy() (ancorată în distribuția Monero).
    Cost ≥ 0 mereu. Ring puternic → cost mare; ring slab → cost mic.
    """
    if not ring_members:
        return 0.0
    return max(0.0, ring_entropy(ring_members))


def is_goal(parsed_tx):
    """
    G1: stare-scop = origine DETERMINISTĂ (o proprietate reală a rețelei).
      - coinbase            → moneda a fost CREATĂ aici (nu există „înainte")
      - ring size 1 (sweep) → sursă cunoscută cu CERTITUDINE (zero ambiguitate)

    IMPORTANT: "dead-end" (nod fără succesori lizibili) NU este scop. Acela este
    CĂUTARE EPUIZATĂ, nu origine atinsă — sunt lucruri diferite (vezi astar).
    Returnează (is_goal: bool, reason: str|None).
    """
    if is_coinbase_tx(parsed_tx):
        return True, "coinbase"
    rs = int(parsed_tx.get("ring_size", 0) or 0)
    if rs == 1:
        return True, "ring1"
    return False, None


def h_estimate(meta):
    """
    H2 informată și admisibilă: costul minim al unui hop care iese din nod.

    meta: dict-ul produs de load() în astar (conține is_coinbase + rings).
    - nod scop (coinbase / ring-1): h = 0
    - altfel: h = min peste ringuri din entropia ring-ului (cel mai ieftin hop).
      Dacă nodul nu are ringuri lizibile (dead-end), nu mai există hop posibil →
      h = 0 (nu poate supraestima un cost rămas care e, de fapt, indefinit).

    Mărginire inferioară demonstrată în comentariul de mai sus ⇒ A* rămâne optim.
    Variază per nod ⇒ informată (nu UCS).
    """
    is_g, _ = is_goal(meta["tx"])
    if is_g:
        return 0.0
    rings = meta.get("rings") or []
    costs = [edge_cost_bits(r) for r in rings if r]
    if not costs:
        return 0.0  # dead-end: niciun hop posibil; 0 e admisibil prin definiție
    return max(0.0, min(costs))


def _make_loader(current_height, cache):
    """Construiește un loader cu cache pentru tranzacții parsate + ringuri."""
    def load(txid):
        if txid in cache:
            return cache[txid]
        ptx = fetch_parsed(txid, current_height)
        if not ptx:
            cache[txid] = None
            return None
        cb = is_coinbase_tx(ptx)
        if cb:
            rings, opac, entropy, rsize = [], None, None, 0
        else:
            rings, _ = build_ring_members_info(ptx, current_height)
            info = opacity_heuristic(ptx, rings)
            opac, entropy, rsize = info["opacity"], info["h_entropy"], info["ring_size"]
        meta = {
            "tx": ptx, "is_coinbase": cb, "rings": rings,
            "height": ptx.get("block_height"),
            "opacity": opac, "entropy": entropy,
            "ring_size": rsize, "rct_type": int(ptx.get("rct_type", 0) or 0),
        }
        cache[txid] = meta
        return meta
    return load


def _astar_single_source(start_txid, start_first_ring, load, max_depth):
    """
    O singură căutare A* (G1 + C2 + H2) care pornește din start_txid, dar cu PRIMUL
    pas restrâns la ringul `start_first_ring` (un input specific al tranzacției de
    start). Restul căutării e A* complet, mereu înapoi în timp.

    Returnează: (path_txids, came_from, g_score, goal_txid, goal_reason,
                 deepest_dead_end). path_txids = drumul optim start..goal (sau None).
    """
    import heapq as _hq
    g_score = {start_txid: 0.0}
    came_from = {}
    depth_of = {start_txid: 0}
    open_heap = [(0.0, 0.0, start_txid)]
    closed = set()
    goal_txid = None
    goal_reason = None
    deepest_dead_end = None
    deepest_dead_end_depth = -1

    while open_heap:
        f_cur, g_cur, current_id = _hq.heappop(open_heap)
        if current_id in closed:
            continue
        closed.add(current_id)
        meta = load(current_id)
        if meta is None:
            continue
        depth = depth_of.get(current_id, 0)

        # ── SCOP (G1): doar coinbase / ring-1 ──
        goal_flag, reason = is_goal(meta["tx"])
        if goal_flag:
            goal_txid = current_id
            goal_reason = reason
            break

        # ── Succesori ──
        # La PRIMUL pas (start), restrângem la ringul dat (acest input). După aceea,
        # toate ringurile nodului curent.
        if current_id == start_txid:
            rings_to_expand = [start_first_ring] if start_first_ring else []
        else:
            rings_to_expand = meta["rings"] if (not meta["is_coinbase"] and depth < max_depth) else []

        successors = []
        for r in rings_to_expand:
            if not r:
                continue
            suspect = max(r, key=lambda m: member_real_likelihood(m, ring=r))
            src = suspect.get("src_txid")
            if not src:
                continue
            successors.append({"src": src, "ring": r, "label": dominant_heuristic(r)})

        if not successors:
            if depth > deepest_dead_end_depth:
                deepest_dead_end = current_id
                deepest_dead_end_depth = depth
            continue

        for sc in successors:
            src = sc["src"]
            if src in closed:
                continue
            cost = edge_cost_bits(sc["ring"])           # C2
            tentative_g = g_cur + cost
            if src not in g_score or tentative_g < g_score[src]:
                smeta = load(src)
                if smeta is None:
                    continue
                h_src = h_estimate(smeta)               # H2
                g_score[src] = tentative_g
                depth_of[src] = depth + 1
                pmeta = load(current_id)
                jump = None
                if pmeta and pmeta["height"] is not None and smeta["height"] is not None:
                    jump = pmeta["height"] - smeta["height"]
                came_from[src] = {
                    "parent": current_id,
                    "label": sc["label"],
                    "cost": round(cost, 4),
                    "jump": jump,
                }
                _hq.heappush(open_heap, (tentative_g + h_src, tentative_g, src))

    # Reconstrucția drumului optim
    path = None
    if goal_txid is not None:
        path = [goal_txid]
        while path[-1] in came_from:
            path.append(came_from[path[-1]]["parent"])
        path.reverse()

    return path, came_from, g_score, goal_txid, goal_reason, deepest_dead_end


def astar_privacy(start_txid, current_height, max_depth=ASTAR_MAX_DEPTH):
    """
    Suprafața de atac completă: rulează câte o căutare A* INDEPENDENTĂ pentru
    FIECARE input (ring) al tranzacției de start. Fiecare căutare găsește drumul
    de COST MINIM (incertitudine cumulată, în biți) pentru acel input specific,
    până la cea mai apropiată origine deterministă (coinbase / ring-1).

    Toate drumurile optime sunt apoi UNITE într-un singur arbore cu rădăcina în
    tranzacția analizată. Astfel fiecare ramură este un drum A* legitim optim
    (nu o explorare best-first), iar vizualizarea arată cum FIECARE input
    contribuie la suprafața de atac.

    Interpretare: ramură ieftină = input ușor de trasat; ramură scumpă sau fără
    scop = input robust. Costul minim pe toate ramurile = cea mai slabă verigă.
    """
    start_tx = fetch_parsed(start_txid, current_height)
    if not start_tx:
        return {"error": "tx negăsită"}

    cache = {}
    load = _make_loader(current_height, cache)
    start_meta = load(start_txid)
    if start_meta is None:
        return {"error": "tx negăsită"}

    start_rings = start_meta["rings"]

    # Nodul rădăcină (tranzacția analizată) — adăugat o singură dată.
    nodes = [{
        "txid": start_txid, "short": short_txid(start_txid),
        "height": start_meta["height"], "opacity": start_meta["opacity"],
        "entropy": start_meta["entropy"], "ring_size": start_meta["ring_size"],
        "rct_type": start_meta["rct_type"],
        "rct_name": RCT_TYPES.get(start_meta["rct_type"], "?"),
        "depth": 0, "is_start": True, "is_target": False, "is_coinbase": False,
        "g_cost": 0.0,
    }]
    edges = []
    seen_nodes = {start_txid}

    branch_results = []     # rezumat per input
    any_goal = False
    any_exhausted = False
    min_branch_cost = None  # cea mai slabă verigă (cost minim spre un scop)

    # ── O căutare A* per input ───────────────────────────────
    for ring_idx, ring in enumerate(start_rings):
        if not ring:
            continue
        path, came_from, g_score, goal_txid, goal_reason, dead_end = \
            _astar_single_source(start_txid, ring, load, max_depth)

        if path is None:
            # Acest input nu a atins o origine (dead-end sau adâncime maximă).
            branch_results.append({
                "input_index": ring_idx,
                "goal_reached": False,
                "search_exhausted": dead_end is not None,
                "total_cost": None,
                "goal_reason": None,
            })
            if dead_end is not None:
                any_exhausted = True
            continue

        any_goal = True
        branch_cost = round(g_score.get(goal_txid, 0.0), 4)
        if min_branch_cost is None or branch_cost < min_branch_cost:
            min_branch_cost = branch_cost
        branch_results.append({
            "input_index": ring_idx,
            "goal_reached": True,
            "search_exhausted": False,
            "total_cost": branch_cost,
            "goal_reason": goal_reason,
        })

        # ── Adăugăm nodurile + muchiile acestui drum în arborele comun ──
        for i, txid in enumerate(path):
            if i == 0:
                continue  # rădăcina e deja adăugată
            m = load(txid)
            is_goal_node = (txid == goal_txid)
            if txid not in seen_nodes:
                seen_nodes.add(txid)
                nodes.append({
                    "txid": txid, "short": short_txid(txid),
                    "height": m["height"] if m else None,
                    "opacity": m["opacity"] if m else None,
                    "entropy": m["entropy"] if m else None,
                    "ring_size": m["ring_size"] if m else 0,
                    "rct_type": m["rct_type"] if m else 0,
                    "rct_name": RCT_TYPES.get(m["rct_type"] if m else 0, "?"),
                    "depth": i,
                    "is_start": False,
                    "is_target": is_goal_node,
                    "is_coinbase": bool(m and m["is_coinbase"]),
                    "g_cost": round(g_score.get(txid, 0.0), 4),
                })
            cf = came_from[txid]
            # Evităm muchii duplicate (dacă două ramuri împart un sub-drum).
            if not any(e["from"] == cf["parent"] and e["to"] == txid for e in edges):
                edges.append({
                    "from": cf["parent"],
                    "to": txid,
                    "label": ("output coinbase (capăt de lanț)" if (m and m["is_coinbase"])
                              else cf["label"]),
                    "cost": cf["cost"],
                    "jump": cf["jump"],
                    "to_coinbase": bool(m and m["is_coinbase"]),
                })

    # ── Niciun input nu a atins o origine ────────────────────
    if not any_goal:
        return {
            "nodes": nodes, "edges": [],
            "goal_reached": False,
            "goal_reason": None,
            "search_exhausted": any_exhausted,
            "total_cost": None,
            "depth": 0, "max_depth": max_depth,
            "inputs_total": len([r for r in start_rings if r]),
            "branches": branch_results,
            "verdict": "search_exhausted" if any_exhausted else "opaque",
            "note": ASTAR_NOTE,
        }

    # ── Verdict bazat pe cea mai SLABĂ verigă (cost minim pe ramuri) ──
    # Praguri în biți. Reper: un hop pe ring 16 uniform ≈ 4 biți.
    coinbase_branches = sum(1 for b in branch_results if b["goal_reason"] == "coinbase")
    if min_branch_cost is not None and min_branch_cost < 2.0:
        verdict = "weak"
    elif min_branch_cost is not None and min_branch_cost < 6.0:
        verdict = "medium"
    else:
        verdict = "opaque"

    return {
        "nodes": nodes,
        "edges": edges,
        "goal_reached": True,
        "goal_reason": None,                 # mai multe ramuri; vezi branches
        "search_exhausted": False,
        "total_cost": min_branch_cost,       # cea mai slabă verigă
        "depth": max((n["depth"] for n in nodes), default=0),
        "max_depth": max_depth,
        "inputs_total": len([r for r in start_rings if r]),
        "inputs_reached_goal": sum(1 for b in branch_results if b["goal_reached"]),
        "coinbase_branches": coinbase_branches,
        "branches": branch_results,
        "verdict": verdict,
        "note": ASTAR_NOTE,
    }


ASTAR_NOTE = (
    "A* găsește drumul de COST MINIM (incertitudine cumulată, în biți) de la "
    "tranzacția analizată la cea mai apropiată origine DETERMINISTĂ (coinbase sau "
    "ring-1). Un dead-end (nod fără succesori lizibili) NU e tratat ca scop, ci ca "
    "CĂUTARE EPUIZATĂ — capătul informației observabile, nu o origine. Costul "
    "muchiei = entropia ring-ului, derivată din distribuția reală de decoy "
    "selection Monero (log-gamma, shape 19.28, scale 1/1.61). Euristica h este o "
    "mărginire inferioară admisibilă (costul minim al unui hop din nod), deci "
    "drumul returnat este optim. Acestea sunt euristici probabilistice, NU dovezi: "
    "drumul este ipoteza de minimă rezistență a unui adversar optim, nu un flux "
    "confirmat. Cost mic = cărări sigure = tranzacție ușor de trasat; cost mare = "
    "adversarul învinge multă incertitudine = tranzacție robustă."
)


def extract_tx_info(tx):
    extra = tx.get("extra_parsed", {}) or {}

    return {
        "txid": tx.get("hash") or tx.get("txid"),
        "block_height": tx.get("block_height"),
        "block_timestamp": tx.get("block_timestamp"),
        "version": tx.get("version"),
        "size_bytes": tx.get("size_bytes"),

        "ring_size": tx.get("ring_size", 0),
        "ring_size_min": tx.get("ring_size_min", 0),
        "ring_size_max": tx.get("ring_size_max", 0),
        "ring_sizes": tx.get("ring_sizes", []),

        "rct_type": tx.get("rct_type", 0),
        "rct_type_name": RCT_TYPES.get(tx.get("rct_type", 0), "Necunoscut"),

        "fee_atomic": tx.get("fee_atomic", 0),
        "fee_xmr": round((tx.get("fee_atomic", 0) or 0) / ATOMIC_PER_XMR, 12),

        "inputs_count": tx.get("inputs_count", 0),
        "outputs_count": tx.get("outputs_count", 0),

        "bulletproofs_count": tx.get("bulletproofs_count", 0),
        "bulletproofs_plus": tx.get("bulletproofs_plus_count", 0),

        "unlock_time": tx.get("unlock_time", 0),
        "confirmations": tx.get("confirmations", 0),
        "double_spend_seen": tx.get("double_spend_seen", False),

        "tx_public_key": extra.get("tx_public_key", ""),
        "additional_pubkeys_count": extra.get("additional_pubkeys_count", 0),
        "payment_id_enc": extra.get("payment_id_encrypted", ""),
        "payment_id_plain": extra.get("payment_id_plain", ""),
        "extra_nonce": extra.get("extra_nonce", ""),
        "extra_raw_len": extra.get("raw_extra_len", 0),
        "extra_unknown_tags": extra.get("unknown_tags", []),

        "is_coinbase": tx.get("is_coinbase", False),

        # Proprietatile de privacy Monero pentru UI.
        "addresses_visible": False,
        "sender_visible": False,
        "amount_visible": False,
    }


# ════════════════════════════════════════════════════════════
#  ENDPOINTS
# ════════════════════════════════════════════════════════════

@app.route("/api/txids")
def get_all_txids():
    con = get_db()
    rows = con.execute("SELECT txid, block_height FROM transactions ORDER BY block_height").fetchall()
    con.close()

    return jsonify({
        "count": len(rows),
        "transactions": [{"txid": r["txid"], "block_height": r["block_height"]} for r in rows],
    })


@app.route("/api/score/monero/<txid>")
def get_score(txid):
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return jsonify({"error": "txid invalid"}), 400

    con = get_db()
    row = con.execute("SELECT txid FROM transactions WHERE txid = ?", (txid,)).fetchone()
    con.close()

    result, err = get_transactions([txid])
    if err or not result:
        return jsonify({"error": f"Tranzactia nu a fost gasita: {err}"}), 404

    txs = result.get("txs", [])
    if not txs:
        return jsonify({"error": "Tranzactia nu exista in blockchain"}), 404

    tx = parse_rpc_tx(txid, txs[0])

    if tx.get("is_coinbase"):
        return jsonify({"error": "Aceasta e o tranzactie coinbase/miner, nu are scor de privacy"}), 400

    return jsonify({
        "in_demo_db": row is not None,
        "tx_info": extract_tx_info(tx),
        "privacy": calculate_score(tx),
        # Indicator pentru frontend că poate deschide graful A* într-un tab nou.
        "astar_available": tx.get("inputs_count", 0) > 0 and not tx.get("is_coinbase"),
    })


@app.route("/api/astar/monero/<txid>")
def get_astar(txid):
    """Returnează DOAR graful A* ca JSON (folosit și de pagina /graph)."""
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return jsonify({"error": "txid invalid"}), 400

    info, _ = rpc("get_info")
    if not info:
        return jsonify({"error": "Nu pot citi height-ul curent"}), 503
    current_height = int(info.get("height", 0) or 0)

    graph = astar_privacy(txid, current_height)
    if "error" in graph:
        return jsonify(graph), 404
    return jsonify(graph)


@app.route("/graph/monero/<txid>")
def graph_page(txid):
    """
    Pagină HTML standalone (se deschide în tab nou de browser).
    Diagramă SVG sus (noduri + săgeți), detalii complete jos.
    """
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return Response("<h1>txid invalid</h1>", mimetype="text/html"), 400
    safe_txid = html_lib.escape(txid)
    return Response(GRAPH_HTML.replace("__TXID__", safe_txid), mimetype="text/html")


@app.route("/api/random")
def random_tx():
    """
    Alege un txid aleatoriu din TOT blockchain-ul sincronizat.
    Monero get_block.json tx_hashes nu include miner_tx, deci nu selecteaza coinbase.
    """
    result, err = rpc("get_info")
    if not result:
        return jsonify({"error": f"Nu pot citi info: {err}"}), 503

    max_height = int(result.get("height", 0) or 0) - 1
    if max_height < 0:
        return jsonify({"error": "Blockchain height invalid"}), 503

    attempts = 0
    while True:
        attempts += 1
        height = rnd.randint(0, max_height)

        block_result, _ = rpc("get_block", {"height": height})
        if not block_result:
            continue

        try:
            block_json = json.loads(block_result.get("json", "{}"))
        except json.JSONDecodeError:
            continue

        tx_hashes = block_json.get("tx_hashes", []) or []
        if not tx_hashes:
            continue

        txid = rnd.choice(tx_hashes)

        return jsonify({
            "txid": txid,
            "block_height": height,
            "attempts": attempts,
            "range": {"start": 0, "end": max_height},
        })


@app.route("/api/health")
def health():
    try:
        con = get_db()
        count = con.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        con.close()
        db_ok = True
    except Exception:
        db_ok = False
        count = 0

    result, err = rpc("get_info")
    node_ok = result is not None

    return jsonify({
        "db": {"ok": db_ok, "tx_count": count},
        "node": {
            "ok": node_ok,
            "height": result.get("height") if node_ok else None,
            "stagenet": result.get("stagenet") if node_ok else None,
            "error": err,
        },
        "status": "ok" if db_ok and node_ok else "degraded",
    })


# ── Pagina HTML standalone pentru graful A* ──────────────────
GRAPH_HTML = r"""<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Traseu A* — Privacy-O-Meter Monero</title>
<style>
  :root {
    --orange: #F26822;
    --bg: #faf9f7;
    --card: #ffffff;
    --border: #e7e3dd;
    --text: #1a1a18;
    --text2: #5f5e5a;
    --text3: #908d87;
    --green: #1D9E75; --green-bg:#E1F5EE; --green-tx:#085041;
    --yellow:#EF9F27; --yellow-bg:#FAEEDA; --yellow-tx:#633806;
    --red:#E24B4A; --red-bg:#FCEBEB; --red-tx:#501313;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }
  .wrap { max-width: 980px; margin: 0 auto; padding: 32px 20px 80px; }
  header { border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 28px; }
  .kicker { font-size: 11px; letter-spacing: .1em; text-transform: uppercase; color: var(--orange); font-weight: 600; }
  h1 { font-size: 24px; margin: 6px 0 4px; font-family: Georgia, serif; }
  .txid { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12px; color: var(--text3); word-break: break-all; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
  .card h2 { font-size: 12px; letter-spacing: .08em; text-transform: uppercase; color: var(--text3); margin: 0 0 16px; font-weight: 600; }
  .intro { font-size: 13px; color: var(--text2); margin-bottom: 18px; }
  .svg-scroll { width: 100%; overflow-x: auto; overflow-y: hidden; -webkit-overflow-scrolling: touch; border-radius: 10px; }
  .svg-scroll svg { display: block; height: auto; }
  .svg-scroll .ehit { cursor: help; }
  .scroll-hint { font-size: 11px; color: var(--text3); margin: 6px 0 0; }
  .edgelegend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 12px; font-size: 11.5px; color: var(--text2); }
  .edgelegend span { display: inline-flex; align-items: center; gap: 6px; }
  .edgelegend i { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }
  .legend { display: flex; gap: 18px; flex-wrap: wrap; margin-top: 14px; font-size: 12px; color: var(--text2); }
  .legend span { display: inline-flex; align-items: center; gap: 6px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: var(--text3); font-weight: 600; }
  td.mono { font-family: ui-monospace, Menlo, monospace; font-size: 12px; }
  .pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 500; }
  .hop { font-size: 12px; color: var(--text2); }
  .hop .jump { color: var(--text3); font-size: 11px; }
  .verdict { padding: 14px 16px; border-radius: 12px; font-size: 13px; line-height: 1.55; }
  .disclaimer { margin-top: 18px; font-size: 11.5px; font-style: italic; color: var(--text3); border-top: 1px solid var(--border); padding-top: 14px; line-height: 1.6; }
  .loading, .errbox { padding: 50px 20px; text-align: center; color: var(--text2); }
  .errbox { color: var(--red-tx); background: var(--red-bg); border-radius: 12px; }
  .spin { width: 26px; height: 26px; border: 3px solid var(--border); border-top-color: var(--orange); border-radius: 50%; animation: r 0.8s linear infinite; margin: 0 auto 14px; }
  @keyframes r { to { transform: rotate(360deg); } }
  .btn { display:inline-block; margin-top:8px; font-size:12px; color:var(--orange); text-decoration:none; border:1px solid var(--orange); padding:6px 12px; border-radius:8px; cursor:pointer; background:none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="kicker">Privacy-O-Meter · Monero</div>
    <h1>Traseu A* de trasabilitate</h1>
    <div class="txid">tx __TXID__</div>
  </header>
  <div id="root">
    <div class="loading"><div class="spin"></div>Se calculează traseul A*… (poate dura câteva secunde, se fac apeluri RPC live)</div>
  </div>
</div>

<script>
const TXID = "__TXID__";
const API = ""; // aceeași origine ca serverul Flask (port 5002)

function opClass(op) {
  if (op == null) return { dot: "#9b9893", bg: "#efece7", tx: "#5f5e5a" }; // coinbase / terminal
  if (op >= 0.7) return { dot: "var(--green)", bg: "var(--green-bg)", tx: "var(--green-tx)" };
  if (op >= 0.4) return { dot: "var(--yellow)", bg: "var(--yellow-bg)", tx: "var(--yellow-tx)" };
  return { dot: "var(--red)", bg: "var(--red-bg)", tx: "var(--red-tx)" };
}
function esc(s){ return String(s==null?"":s).replace(/[&<>"]/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[c])); }
function fmt(n){ return n==null ? "?" : Number(n).toLocaleString("ro-RO"); }
function fmtJump(j){
  if (j == null) return "—";
  const sign = j < 0 ? "înainte" : "înapoi";
  return "~" + fmt(Math.abs(j)) + " blocuri " + sign;
}
// Mapează euristica dominantă a unei muchii la o culoare + cod scurt (pentru iconiță).
function edgeStyle(label) {
  const l = (label || "").toLowerCase();
  if (l.includes("coinbase"))  return { color: "#9b9893", code: "CB",  name: "output coinbase (capăt de lanț)" };
  if (l.includes("age bias"))  return { color: "#C2410C", code: "AGE", name: "age bias (membru mult mai vechi)" };
  if (l.includes("timing"))    return { color: "#B45309", code: "TMG", name: "timing (cheltuială imediată)" };
  if (l.includes("ring size")) return { color: "#1D6FB8", code: "RNG", name: "ring size mic" };
  return { color: "#6B7280", code: "RM", name: label || "ring member" };
}

function buildSVG(nodes, edges) {
  // ── Layout de tip ARBORE care respectă topologia reală (e.from / e.to).
  //    Nu mai presupune lanț liniar: un nod cu mai mulți copii îi ramifică.
  const nodeW = 260, nodeH = 84, rowGap = 76, colGap = 28;
  const padX = 30, padY = 36;

  // Index noduri după txid + structura părinte→copii din muchii.
  const byId = {};
  nodes.forEach(n => { byId[n.txid] = n; });

  const childrenOf = {};   // txid -> [{node, edge}]
  const parentOf = {};     // txid -> parent txid
  const hasParent = {};
  edges.forEach(e => {
    if (!byId[e.from] || !byId[e.to]) return;
    (childrenOf[e.from] = childrenOf[e.from] || []).push({ node: byId[e.to], edge: e });
    parentOf[e.to] = e.from;
    hasParent[e.to] = true;
  });

  // Rădăcina = nodul de start (sau primul fără părinte).
  let root = nodes.find(n => n.is_start) || nodes.find(n => !hasParent[n.txid]) || nodes[0];

  // ── Pasul 1: lățimea fiecărui subarbore (în "unități de coloană"),
  //    ca frații să nu se suprapună. Recursiv, cu protecție la cicluri.
  const subtreeW = {};
  function measure(txid, seen) {
    if (seen.has(txid)) return 1;
    seen.add(txid);
    const kids = childrenOf[txid] || [];
    if (kids.length === 0) { subtreeW[txid] = 1; return 1; }
    let w = 0;
    kids.forEach(k => { w += measure(k.node.txid, seen); });
    subtreeW[txid] = Math.max(1, w);
    return subtreeW[txid];
  }
  measure(root.txid, new Set());

  // ── Pasul 2: poziții. x în "unități de coloană", y din depth real.
  const pos = {};          // txid -> {col, row}
  let maxCol = 0, maxRow = 0;
  function place(txid, colStart, row, seen) {
    if (seen.has(txid)) return;
    seen.add(txid);
    const w = subtreeW[txid] || 1;
    const centerCol = colStart + w / 2;
    pos[txid] = { col: centerCol, row };
    maxCol = Math.max(maxCol, centerCol);
    maxRow = Math.max(maxRow, row);
    let cursor = colStart;
    (childrenOf[txid] || []).forEach(k => {
      const kw = subtreeW[k.node.txid] || 1;
      place(k.node.txid, cursor, row + 1, seen);
      cursor += kw;
    });
  }
  place(root.txid, 0, 0, new Set());

  // Noduri orfane (dacă A* a produs vreun nod nelegat) — pe un rând nou.
  nodes.forEach(n => {
    if (!pos[n.txid]) { maxRow += 1; pos[n.txid] = { col: 0.5, row: maxRow }; maxCol = Math.max(maxCol, 0.5); }
  });

  const colUnit = nodeW + colGap;
  const rowUnit = nodeH + rowGap;
  const W = padX*2 + Math.max(1, Math.ceil(maxCol*2)/2) * colUnit + nodeW/2 + 60;
  const H = padY*2 + (maxRow+1)*nodeH + maxRow*rowGap;

  const cxOf = txid => padX + (pos[txid].col - 0.5) * colUnit + nodeW/2;
  const yTop = txid => padY + pos[txid].row * rowUnit;

  // Lățime/înălțime EXPLICITE în pixeli (nu doar viewBox) → SVG-ul își păstrează
  // dimensiunea reală și containerul .svg-scroll permite scroll orizontal.
  const Wr = Math.round(W), Hr = Math.round(H);
  let s = `<svg width="${Wr}" height="${Hr}" viewBox="0 0 ${Wr} ${Hr}" xmlns="http://www.w3.org/2000/svg" role="img">`;
  s += `<defs><marker id="arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L8,3 L0,6 Z" fill="var(--text3)"/></marker></defs>`;

  // ── Muchii: de la BAZA părintelui (e.from) la VÂRFUL copilului (e.to).
  //    Un punct mic colorat pe mijloc; eticheta completă + cost apar la hover.
  edges.forEach(e => {
    if (!pos[e.from] || !pos[e.to]) return;
    const x1 = cxOf(e.from), y1 = yTop(e.from) + nodeH;
    const x2 = cxOf(e.to),   y2 = yTop(e.to) - 4;
    const my = (y1 + y2) / 2;
    const es = edgeStyle(e.label);
    // Conector tip "cot" (vertical-orizontal-vertical) pentru ramificații clare.
    s += `<path d="M ${x1} ${y1} L ${x1} ${my} L ${x2} ${my} L ${x2} ${y2}" fill="none" stroke="${es.color}" stroke-width="2" marker-end="url(#arrow)" opacity="0.85"/>`;
    // Punct mic pe mijlocul muchiei, cu tooltip nativ la hover (fără text vizibil).
    const ix = x2, iy = my;
    const costTxt = e.cost != null ? (" · cost " + Number(e.cost).toFixed(2) + " biți") : "";
    const jumpTxt = e.jump != null ? (" · salt " + fmtJump(e.jump)) : "";
    s += `<g class="ehit"><title>${esc(es.name)}${esc(costTxt)}${esc(jumpTxt)}</title>`;
    s += `<circle cx="${ix}" cy="${iy}" r="6" fill="${es.color}" stroke="var(--card)" stroke-width="1.5"/>`;
    s += `</g>`;
  });

  // ── Noduri.
  nodes.forEach(n => {
    if (!pos[n.txid]) return;
    const c = opClass(n.opacity);
    const x = cxOf(n.txid) - nodeW/2;
    const y = yTop(n.txid);
    const highlight = n.is_target || n.is_coinbase || n.is_start;
    const stroke = n.is_start ? "var(--orange)"
                 : n.is_target ? c.dot
                 : n.is_coinbase ? "#9b9893"
                 : "var(--border)";
    const fill = (n.is_target || n.is_coinbase) ? c.bg : "var(--card)";
    s += `<rect x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="12" fill="${fill}" stroke="${stroke}" stroke-width="${highlight?2:1}"${n.is_coinbase?' stroke-dasharray="4 3"':''}/>`;
    s += `<circle cx="${x+20}" cy="${y+24}" r="6" fill="${c.dot}"/>`;
    s += `<text x="${x+36}" y="${y+28}" font-size="13" font-weight="600" font-family="ui-monospace,Menlo,monospace" fill="var(--text)">${esc(n.short)}</text>`;
    let tag = n.is_start ? "tranzacția analizată"
            : n.is_coinbase ? "output coinbase (capăt de lanț)"
            : n.is_target ? "nod de minimă opacitate"
            : `hop ${n.depth}`;
    s += `<text x="${x+36}" y="${y+46}" font-size="10.5" fill="var(--text3)">${esc(tag)}</text>`;
    const entTxt = n.entropy == null ? "—" : Number(n.entropy).toFixed(2);
    s += `<text x="${x+20}" y="${y+68}" font-size="11" fill="var(--text2)">bloc ${fmt(n.height)} · ring ${n.ring_size} · entropie ${entTxt}</text>`;
    if (n.opacity == null) {
      s += `<rect x="${x+nodeW-84}" y="${y+14}" width="70" height="22" rx="11" fill="${c.bg}"/>`;
      s += `<text x="${x+nodeW-49}" y="${y+29}" font-size="10.5" font-weight="600" fill="${c.tx}" text-anchor="middle">coinbase</text>`;
    } else {
      const opTxt = Number(n.opacity).toFixed(2);
      s += `<rect x="${x+nodeW-64}" y="${y+14}" width="50" height="22" rx="11" fill="${c.bg}"/>`;
      s += `<text x="${x+nodeW-39}" y="${y+29}" font-size="12" font-weight="600" fill="${c.tx}" text-anchor="middle">${opTxt}</text>`;
    }
  });

  s += `</svg>`;
  return s;
}

function render(g) {
  const { nodes, edges, depth, max_depth, verdict, note, total_cost, goal_reached, goal_reason,
          inputs_total, inputs_reached_goal, coinbase_branches } = g;
  const root = document.getElementById("root");

  let h = "";

  // ── Diagrama SVG ──
  h += `<div class="card">`;
  h += `<h2>Suprafața de atac — câte un drum A* per input</h2>`;
  h += `<div class="intro">Pentru <b>fiecare input</b> al tranzacției rulez o căutare A* independentă, care găsește drumul de <b>cost minim</b> spre cea mai apropiată origine deterministă (coinbase sau ring-1), mergând înapoi în timp prin ring members. Fiecare ramură din arbore e un drum A* optim pentru acel input. Costul unui hop = incertitudinea (entropia ring-ului, în biți) pe care un adversar trebuie să o învingă. Ramură ieftină = input ușor de trasat. Estimare probabilistică, nu o identificare.</div>`;
  h += `<div class="svg-scroll">` + buildSVG(nodes, edges) + `</div>`;
  const branchMax = (() => {
    const cnt = {};
    edges.forEach(e => { cnt[e.from] = (cnt[e.from]||0)+1; });
    return Object.values(cnt).reduce((a,b)=>Math.max(a,b),0);
  })();
  if (branchMax >= 3) {
    h += `<div class="scroll-hint">↔ Diagramă lată (${branchMax} ramuri dintr-un nod) — derulează orizontal pentru a vedea toate ramurile.</div>`;
  }
  h += `<div class="legend">
    <span><i class="dot" style="background:var(--green)"></i> opacitate ridicată (≥0.70)</span>
    <span><i class="dot" style="background:var(--yellow)"></i> medie (0.40–0.70)</span>
    <span><i class="dot" style="background:var(--red)"></i> scăzută (&lt;0.40)</span>
    <span><i class="dot" style="background:#9b9893"></i> coinbase / scop (capăt de lanț)</span>
  </div>`;
  h += `</div>`;

  // ── Card cost A* (cea mai slabă verigă peste toate inputurile) ──
  if (total_cost != null) {
    const costColor = total_cost < 2.0 ? "var(--red-tx)" : (total_cost < 6.0 ? "var(--yellow-tx)" : "var(--green-tx)");
    const costBg    = total_cost < 2.0 ? "var(--red-bg)" : (total_cost < 6.0 ? "var(--yellow-bg)" : "var(--green-bg)");
    const reachedTxt = (inputs_reached_goal != null && inputs_total != null)
      ? `${inputs_reached_goal} din ${inputs_total} inputuri au atins o origine`
      : "";
    h += `<div class="card"><h2>Cost A* — cea mai slabă verigă</h2>`;
    h += `<div style="display:flex;gap:20px;flex-wrap:wrap;align-items:center">`;
    h += `<div style="font-size:30px;font-weight:700;color:${costColor};background:${costBg};padding:8px 18px;border-radius:14px">${Number(total_cost).toFixed(2)} <span style="font-size:14px;font-weight:500">biți</span></div>`;
    h += `<div style="font-size:13px;color:var(--text2);line-height:1.55;flex:1;min-width:220px">Rulez o căutare A* independentă pentru <b>fiecare input</b> al tranzacției. Numărul afișat este costul celui mai <b>ieftin</b> drum optim spre o origine, peste toate inputurile — adică cea mai slabă verigă. ${esc(reachedTxt)}${coinbase_branches?` · ${coinbase_branches} ramuri se încheie la o coinbase`:""}.</div>`;
    h += `</div></div>`;
  }

  // ── Verdict (bazat pe cea mai slabă verigă) ──
  let vbg, vtx, vbd, vmsg;
  if (verdict === "weak") {
    vbg = "var(--red-bg)"; vtx = "var(--red-tx)"; vbd = "var(--red)";
    vmsg = `Cel puțin un input are un drum spre origine foarte IEFTIN (${Number(total_cost).toFixed(2)} biți). Acea ramură a avut cărări cu ambiguitate mică — un adversar le-ar parcurge cu incertitudine redusă, deci e veriga slabă. O tranzacție e atât de trasabilă cât e cel mai expus input al ei.`;
  } else if (verdict === "medium") {
    vbg = "var(--yellow-bg)"; vtx = "var(--yellow-tx)"; vbd = "var(--yellow)";
    vmsg = `Cea mai ieftină ramură costă ${Number(total_cost).toFixed(2)} biți. Niciun input nu e trivial de trasat, dar nici robust. Zonă de mijloc — un adversar ar învinge o incertitudine rezonabilă pe veriga cea mai slabă.`;
  } else {
    vbg = "var(--green-bg)"; vtx = "var(--green-tx)"; vbd = "var(--green)";
    vmsg = `Chiar și cea mai slabă verigă e SCUMPĂ${total_cost!=null?" ("+Number(total_cost).toFixed(2)+" biți)":""}. Toate inputurile necesită învingerea unei incertitudini mari pentru a fi trasate — legăturile de proveniență sunt fragile pe toate ramurile. Tranzacția e robustă.`;
  }
  h += `<div class="card"><h2>Concluzia analizei</h2><div class="verdict" style="background:${vbg};color:${vtx};border-left:3px solid ${vbd}">${esc(vmsg)}</div></div>`;

  // ── Tabel detalii noduri ──
  h += `<div class="card"><h2>Detalii noduri</h2><table><thead><tr>
    <th>#</th><th>Tranzacție</th><th>Bloc</th><th>Ring</th><th>RingCT</th><th>Entropie</th><th>Opacitate</th><th>g(n) biți</th>
  </tr></thead><tbody>`;
  nodes.forEach((n, i) => {
    const c = opClass(n.opacity);
    const role = n.is_start ? "start"
               : n.is_coinbase ? "scop·coinbase"
               : n.is_target ? "scop"
               : "hop "+n.depth;
    const entTxt = n.entropy == null ? "—" : Number(n.entropy).toFixed(3);
    const opTxt = n.opacity == null
      ? `<span class="pill" style="background:${c.bg};color:${c.tx}">coinbase</span>`
      : `<span class="pill" style="background:${c.bg};color:${c.tx}">${Number(n.opacity).toFixed(2)}</span>`;
    const gTxt = n.g_cost == null ? "—" : Number(n.g_cost).toFixed(2);
    h += `<tr>
      <td>${i}<div style="font-size:10px;color:var(--text3)">${esc(role)}</div></td>
      <td class="mono">${esc(n.short)}</td>
      <td>${fmt(n.height)}</td>
      <td>${n.ring_size}</td>
      <td style="font-size:11px">${esc(n.rct_name)}</td>
      <td>${entTxt}</td>
      <td>${opTxt}</td>
      <td>${gTxt}</td>
    </tr>`;
  });
  h += `</tbody></table>
    <div style="font-size:11px;color:var(--text3);margin-top:8px">g(n) = costul real cumulat (incertitudine în biți) de la start până la nodul n, de-a lungul drumului optim.</div>
  </div>`;

  // ── Tabel hopuri (muchii) ──
  if (edges.length) {
    h += `<div class="card"><h2>Hopuri: cost, euristică și salt în timp</h2><table><thead><tr>
      <th>Hop</th><th>De la → la</th><th>Euristică dominantă</th><th>Cost (biți)</th><th>Salt în traseu</th>
    </tr></thead><tbody>`;
    edges.forEach((e, i) => {
      const fromNode = nodes.find(n => n.txid === e.from);
      const toNode = nodes.find(n => n.txid === e.to);
      const costTxt = e.cost == null ? "—" : Number(e.cost).toFixed(2);
      h += `<tr>
        <td>${i+1}</td>
        <td class="mono">${esc(fromNode?fromNode.short:"?")} → ${esc(toNode?toNode.short:"?")}</td>
        <td class="hop">${esc(e.label)}</td>
        <td class="hop">${costTxt}</td>
        <td class="hop"><span class="jump">${esc(fmtJump(e.jump))}</span></td>
      </tr>`;
    });
    h += `</tbody></table>
      <div style="font-size:11px;color:var(--text3);margin-top:8px">Cost(hop) = entropia ring-ului din care provine member-ul ales (incertitudinea pe care adversarul o învinge). Suma = g(scop).</div>
    </div>`;
  }

  // ── Disclaimer ──
  h += `<div class="card"><div class="disclaimer">${esc(note || "")} Membrii „suspecți" sunt bănuieli educate, nu input-uri reale confirmate — un membru marcat poate fi în realitate un simplu decoy. Distribuția de decoy a Monero (log-gamma) este construită tocmai ca real-ul să fie indistingibil de decoys, deci entropia ringului este folosită aici ca o <b>statistică sumară a ambiguității</b>, NU ca o identificare calibrată a inputului real. Vizualizarea nu constituie o dovadă a fluxului de fonduri.</div></div>`;

  root.innerHTML = h;
}

fetch(`${API}/api/astar/monero/${TXID}`)
  .then(r => r.json().then(d => ({ ok: r.ok, d })))
  .then(({ ok, d }) => {
    if (!ok || d.error) {
      document.getElementById("root").innerHTML =
        `<div class="errbox">Nu am putut calcula traseul A*:<br>${esc(d.error||"eroare necunoscută")}</div>`;
      return;
    }
    if (!d.nodes || d.nodes.length === 0) {
      document.getElementById("root").innerHTML =
        `<div class="errbox">A* nu a putut construi niciun nod (posibil tranzacție fără inputuri RingCT lizibile).</div>`;
      return;
    }
    if (d.goal_reached === false) {
      const root = document.getElementById("root");
      let hh = `<div class="card"><h2>Rezultat A*</h2>`;
      if (d.search_exhausted) {
        // Dead-end: căutare epuizată — NU o origine, ci capătul informației.
        hh += `<div class="verdict" style="background:#f3f1ec;color:var(--text2);border-left:3px solid #9b9893">A* a ajuns la un <b>dead-end</b>: un nod ai cărui ring members nu mai pot fi rezolvați (date indisponibile pe acest nod). Aceasta este <b>căutare epuizată</b>, NU o origine atinsă — sunt lucruri diferite. Nu putem afirma că s-a găsit o sursă; pur și simplu informația observabilă se termină aici. Rezultatul este neconcludent pentru această ramură, nu o vulnerabilitate.</div>`;
      } else {
        // Adâncime maximă fără scop și fără dead-end: privacy puternic.
        hh += `<div class="verdict" style="background:var(--green-bg);color:var(--green-tx);border-left:3px solid var(--green)">A* a explorat până la adâncimea maximă (${esc(String(d.max_depth))}) <b>fără să atingă o origine deterministă</b> și fără dead-end. Niciun drum suficient de ieftin spre o sursă identificabilă nu există în această limită — adversarul s-ar lovi de incertitudine prea mare la fiecare pas. Acesta este cel mai puternic rezultat de confidențialitate posibil.</div>`;
      }
      hh += `<div style="margin-top:14px;font-size:12px;color:var(--text2)">Tranzacția de start: <span class="mono">${esc(d.nodes[0].short)}</span> · bloc ${fmt(d.nodes[0].height)} · ring ${d.nodes[0].ring_size} · entropie ${d.nodes[0].entropy==null?"—":Number(d.nodes[0].entropy).toFixed(3)}</div>`;
      hh += `</div>`;
      hh += `<div class="card"><div class="disclaimer">${esc(d.note||"")}</div></div>`;
      root.innerHTML = hh;
      return;
    }
    render(d);
  })
  .catch(err => {
    document.getElementById("root").innerHTML =
      `<div class="errbox">Eroare de rețea: ${esc(err.message)}<br><button class="btn" onclick="location.reload()">Reîncearcă</button></div>`;
  });
</script>
</body>
</html>"""


if __name__ == "__main__":
    print("Privacy-O-Meter Monero pornit pe http://localhost:5002")
    print(f"   DB:  {DB_PATH}")
    print(f"   RPC: {RPC_URL}")
    print(f"   Graf A*: http://localhost:5002/graph/monero/<txid>")
    app.run(debug=True, host="0.0.0.0", port=5002)
