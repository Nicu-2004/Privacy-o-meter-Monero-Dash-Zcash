#!/usr/bin/env python3
"""
Privacy-O-Meter Zcash — Flask API
Folosire:
  cd ~/zcash
  python3 app.py

Necesită:
  ./src/zcashd -testnet -daemon
"""

from flask import Flask, jsonify, Response
from flask_cors import CORS
import sqlite3
import subprocess
import json
import math
import heapq
import html as html_lib
import random as rnd

app = Flask(__name__)
CORS(app)

# ── Configurare ──────────────────────────────────────────────
DB_PATH          = "zcash.db"
ZCASH_CLI        = "./src/zcash-cli"
NETWORK          = "-testnet"
FEE_STANDARD_ZAT = 1000

# ── Parametri A* (vezi stratul A* de mai jos) ───────────────
ASTAR_MAX_DEPTH = 5          # mai mare decât Monero: lanțuri transparente pot fi lungi
DEPTH_PENALTY   = 0.2        # λ — penalizare de adâncime, în biți (vezi cost)

# Toleranța relativă pentru "valoare egală" la detecția pass-through (round-trip A).
ROUNDTRIP_VALUE_TOL = 0.02   # 2% — acoperă fee-uri mici între intrarea și ieșirea din pool


BIBLIOGRAPHY = {
    "kappos2018": {
        "ref": "Kappos et al. (2018)",
        "title": "An Empirical Analysis of Anonymity in Zcash",
        "venue": "USENIX Security 2018",
    },
    "quesnelle2017": {
        "ref": "Quesnelle (2017)",
        "title": "On the linkability of Zcash transactions",
        "venue": "arXiv:1712.01210",
    },
    "meiklejohn2013": {
        "ref": "Meiklejohn et al. (2013)",
        "title": "A Fistful of Bitcoins: Characterizing Payments Among Men with No Names",
        "venue": "IMC 2013",
    },
}


# ── Helpers ──────────────────────────────────────────────────
def clamp(value, low, high):
    return max(low, min(high, value))


def zcash_cli(*args):
    cmd = [ZCASH_CLI, NETWORK] + list(args)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return None, "zcash-cli timeout"

    if result.returncode != 0:
        return None, result.stderr.strip() or result.stdout.strip()

    return result.stdout.strip(), None


def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


# Cache de tranzacții brute (evită getrawtransaction repetate în timpul A*)
_rawtx_cache = {}


def get_raw_tx(txid):
    """Citește o tranzacție prin getrawtransaction cu verbozitate 1, cu cache."""
    if txid in _rawtx_cache:
        return _rawtx_cache[txid]
    raw, err = zcash_cli("getrawtransaction", txid, "1")
    if err or not raw:
        _rawtx_cache[txid] = None
        return None
    try:
        tx = json.loads(raw)
    except json.JSONDecodeError:
        _rawtx_cache[txid] = None
        return None
    _rawtx_cache[txid] = tx
    return tx


def short_txid(txid):
    if not txid or len(txid) < 12:
        return txid or "?"
    return f"{txid[:6]}…{txid[-4:]}"


def get_spk_addresses(script_pub_key: dict):
    """Extrage adrese transparente din scriptPubKey, compatibil cu mai multe formate RPC."""
    if not isinstance(script_pub_key, dict):
        return []

    addresses = []

    if isinstance(script_pub_key.get("addresses"), list):
        addresses.extend(script_pub_key.get("addresses", []))

    if isinstance(script_pub_key.get("address"), str):
        addresses.append(script_pub_key.get("address"))

    return list(dict.fromkeys(a for a in addresses if a))


def get_vout_addresses(vout):
    addresses = []
    for out in vout or []:
        addresses.extend(get_spk_addresses(out.get("scriptPubKey", {})))
    return list(dict.fromkeys(addresses))


def get_value_zat(vout_item: dict) -> int:
    """Ia valoarea unui vout în zatoshi."""
    if not isinstance(vout_item, dict):
        return 0

    if "valueZat" in vout_item:
        return int(vout_item.get("valueZat") or 0)

    if "valueSat" in vout_item:
        return int(vout_item.get("valueSat") or 0)

    if "value" in vout_item:
        return int(round(float(vout_item.get("value") or 0) * 1e8))

    return 0


def orchard_value_balance_zat(tx: dict) -> int:
    orchard = tx.get("orchard", {}) or {}

    if "valueBalanceZat" in orchard:
        return int(orchard.get("valueBalanceZat") or 0)

    if "valueBalance" in orchard:
        return int(round(float(orchard.get("valueBalance") or 0) * 1e8))

    return 0


def sapling_value_balance_zat(tx: dict) -> int:
    if "valueBalanceZat" in tx:
        return int(tx.get("valueBalanceZat") or 0)

    if "valueBalance" in tx:
        return int(round(float(tx.get("valueBalance") or 0) * 1e8))

    return 0


def classify_tx(tx: dict) -> dict:
    vin     = tx.get("vin", []) or []
    vout    = tx.get("vout", []) or []
    vjs     = tx.get("vjoinsplit", []) or []
    vss     = tx.get("vShieldedSpend", []) or []
    vso     = tx.get("vShieldedOutput", []) or []
    orchard = tx.get("orchard", {}) or {}
    actions = orchard.get("actions", []) or []

    has_t_in       = len(vin) > 0
    has_t_out      = len(vout) > 0
    has_sprout     = len(vjs) > 0
    has_sapling    = len(vss) > 0 or len(vso) > 0
    has_orchard    = len(actions) > 0
    has_shielded   = has_sprout or has_sapling or has_orchard
    shielded_count = len(vjs) + len(vss) + len(vso) + len(actions)

    if not has_shielded:
        direction = "t_to_t"
        tx_type = "transparent (t→t)"
    elif has_shielded and not has_t_in and not has_t_out:
        direction = "z_to_z"
        tx_type = "shielded (z→z)"
    elif has_shielded and has_t_in and not has_t_out:
        direction = "t_to_z"
        tx_type = "mixed_in (t→z)"
    elif has_shielded and not has_t_in and has_t_out:
        direction = "z_to_t"
        tx_type = "mixed_out (z→t)"
    else:
        direction = "mixed_both"
        tx_type = "mixed_both (t↔z↔t)"

    return {
        "vin": vin,
        "vout": vout,
        "vjoinsplit": vjs,
        "vShieldedSpend": vss,
        "vShieldedOutput": vso,
        "orchard": orchard,
        "actions": actions,
        "has_t_in": has_t_in,
        "has_t_out": has_t_out,
        "has_sprout": has_sprout,
        "has_sapling": has_sapling,
        "has_orchard": has_orchard,
        "has_shielded": has_shielded,
        "shielded_count": shielded_count,
        "direction": direction,
        "tx_type": tx_type,
    }


def get_prevout_info(tx: dict):
    """
    Pentru inputuri transparente, citește tranzacțiile anterioare prin txindex.
    Nu folosește getaddresstxids și nu cere insightexplorer/reindex.
    """
    input_addresses = []
    total_in_zat = 0
    warnings = []
    complete = True

    for vin in tx.get("vin", []) or []:
        prev_txid = vin.get("txid")
        prev_n = vin.get("vout")

        if not prev_txid or prev_n is None:
            continue

        raw, err = zcash_cli("getrawtransaction", prev_txid, "1")
        if err or not raw:
            complete = False
            warnings.append(f"Nu pot citi prevout {prev_txid}:{prev_n}: {err}")
            continue

        try:
            prev_tx = json.loads(raw)
            prev_vout = prev_tx.get("vout", [])[int(prev_n)]
        except Exception as e:
            complete = False
            warnings.append(f"Prevout invalid {prev_txid}:{prev_n}: {e}")
            continue

        total_in_zat += get_value_zat(prev_vout)
        input_addresses.extend(get_vout_addresses([prev_vout]))

    return {
        "input_addresses": list(dict.fromkeys(a for a in input_addresses if a)),
        "total_in_zat": total_in_zat,
        "complete": complete,
        "warnings": warnings,
    }


def estimate_public_fee_zat(tx: dict, ctx: dict, prevout: dict):
    """
    Estimare utilă pentru euristici.
    Pentru t→t este fee transparent clasic.
    Pentru tranzacții shielded, valueBalanceZat este metadată publică relevantă,
    dar nu o tratăm ca dovadă absolută fără context suplimentar.
    """
    total_out_zat = sum(get_value_zat(v) for v in tx.get("vout", []) or [])
    orchard_bal = orchard_value_balance_zat(tx)
    sapling_bal = sapling_value_balance_zat(tx)

    if ctx["direction"] == "t_to_t" and prevout["complete"] and ctx["has_t_in"]:
        return max(0, prevout["total_in_zat"] - total_out_zat)

    # Pentru z→z Orchard, valueBalanceZat public este de obicei foarte util ca fee-like fingerprint.
    if ctx["has_orchard"] and orchard_bal != 0:
        return abs(orchard_bal)

    if ctx["has_sapling"] and sapling_bal != 0:
        return abs(sapling_bal)

    # Pentru mixte cu input transparent, încercăm o estimare conservatoare.
    if ctx["has_t_in"] and prevout["complete"]:
        pool_balance = orchard_bal + sapling_bal
        return max(0, prevout["total_in_zat"] - total_out_zat - max(0, pool_balance))

    return None


# ── Euristici Kappos 2018 / Quesnelle 2017 ───────────────────

def detect_pool_passthrough(tx, ctx, prevout):
    """
    (A) Round-trip / pass-through într-o singură tranzacție mixtă.

    Atac (Quesnelle 2017; Kappos 2018): pool-ul shielded e folosit doar ca
    "trecere" — valoarea transparenta care intra (t_in) iese aproape egala ca
    valoare transparenta (t_out). Asta inseamna ca pool-ul NU a amestecat
    efectiv fondurile: senderul si receiverul transparent pot fi legati prin
    potrivirea de valoare.

    Detectabil COMPLET dintr-o singura tranzactie (fara scanare de blocuri):
    necesita tx mixt_both (t_in SI t_out) si valori care se potrivesc in
    toleranta ROUNDTRIP_VALUE_TOL.

    Returneaza dict: {is_passthrough, t_in, t_out, net_pool, reason}.
    """
    result = {"is_passthrough": False, "t_in": None, "t_out": None,
              "net_pool": None, "reason": None}

    if not (ctx["has_t_in"] and ctx["has_t_out"]):
        return result
    if not prevout["complete"]:
        return result

    t_in = prevout["total_in_zat"]
    t_out = sum(get_value_zat(v) for v in ctx["vout"])
    net_pool = orchard_value_balance_zat(tx) + sapling_value_balance_zat(tx)

    result["t_in"] = t_in
    result["t_out"] = t_out
    result["net_pool"] = net_pool

    if t_in <= 0 or t_out <= 0:
        return result

    diff_ratio = abs(t_in - t_out) / max(t_in, t_out)
    if diff_ratio <= ROUNDTRIP_VALUE_TOL:
        result["is_passthrough"] = True
        result["reason"] = (
            f"t_in={t_in} zat ≈ t_out={t_out} zat (diferenta {diff_ratio*100:.2f}%) "
            f"— pool folosit ca pass-through, nu ca mixer"
        )
    return result


def count_shielded_in_block(tx):
    """
    (D) Turnover proxy ieftin: numara cate tranzactii shielded sunt in blocul
    tranzactiei. Daca tx e SINGURA shielded din bloc, contributia ei la
    anonymity set-ul efectiv (in fereastra acelui bloc) e mica (Kappos 2018:
    turnover scazut => anonymity set efectiv mic, sub dimensiunea teoretica
    a pool-ului).

    Cost: 1 apel getblock (verbozitate 1 = lista de txids), apoi citim tipul
    fiecarei tranzactii. Ne oprim dupa ce gasim a doua tx shielded (nu avem
    nevoie de numarul exact, doar daca tx e singura).

    Returneaza dict: {checked, shielded_in_block, is_only_shielded, block_txs}.
    """
    out = {"checked": False, "shielded_in_block": None,
           "is_only_shielded": False, "block_txs": None}

    bhash = tx.get("blockhash")
    if not bhash:
        return out

    raw, err = zcash_cli("getblock", bhash, "1")
    if err or not raw:
        return out
    try:
        block = json.loads(raw)
    except json.JSONDecodeError:
        return out

    txids = block.get("tx", []) or []
    out["block_txs"] = len(txids)
    out["checked"] = True

    this_txid = tx.get("txid")
    shielded = 0
    for tid in txids:
        if tid == this_txid:
            shielded += 1
            if shielded >= 2:
                break
            continue
        other = get_raw_tx(tid)
        if not other:
            continue
        octx = classify_tx(other)
        if octx["has_shielded"]:
            shielded += 1
            if shielded >= 2:
                break

    out["shielded_in_block"] = shielded
    out["is_only_shielded"] = (shielded == 1)
    return out


# ── Scoring Engine Zcash ─────────────────────────────────────
def calculate_score(tx: dict) -> dict:
    """
    Scor unic de confidentialitate Zcash 0-100.

    Model: pornim de la 100 (privacy ideal) si SCADEM penalizari pentru fiecare
    semnal de deanonimizare documentat in literatura Zcash (in special
    Kappos et al. 2018 si Quesnelle 2017). Se afiseaza DOAR factorii care
    schimba scorul (points != 0); factorii informativi neutri nu apar ca
    randuri gri. Fiecare factor penalizat are un "source_key" -> BIBLIOGRAPHY.

    Hedging important: un z→z complet shielded primeste scor mare fiindca
    protocolul ofera protectie criptografica, DAR anonymity set-ul efectiv
    nu poate fi masurat din date publice de tranzactie. Penalizam turnover-ul
    mic doar cand il putem detecta concret (Sprout legacy; tx singura shielded
    in bloc).
    """
    ctx = classify_tx(tx)
    prevout = get_prevout_info(tx)

    breakdown = []
    warnings = list(prevout["warnings"])

    # Coinbase: nu e tranzactie de utilizator pentru scor privacy.
    vin = ctx["vin"]
    if vin and "coinbase" in vin[0]:
        return {
            "score": 0,
            "label": "CRITIC",
            "color": "red",
            "breakdown": [{
                "factor": "Tip tranzactie",
                "detail": "Coinbase — nu este tranzactie de utilizator pentru scor privacy",
                "points": 0,
                "source_key": None,
                "icon": "🔴",
            }],
            "fee_zat": None,
            "warnings": ["coinbase transaction"],
            "bibliography": BIBLIOGRAPHY,
        }

    # Pornim de la privacy ideal si scadem penalizari.
    score = 100

    # ── Transparent leakage (Kappos 2018) ────────────────────
    if ctx["has_t_in"] and ctx["has_t_out"]:
        pts = -35
        score += pts
        breakdown.append({
            "factor": "Transparent leakage (t-in & t-out)",
            "detail": "Inputuri SI outputuri transparente — capetele sunt publice, linkability ridicata prin common-input-ownership si change",
            "points": pts,
            "source_key": "kappos2018",
            "icon": "🔴",
        })
    elif ctx["has_t_in"] or ctx["has_t_out"]:
        pts = -15
        score += pts
        side = "inputuri transparente" if ctx["has_t_in"] else "outputuri transparente"
        breakdown.append({
            "factor": "Transparent leakage (un capat)",
            "detail": f"Exista {side} — un capat al tranzactiei ramane observabil public",
            "points": pts,
            "source_key": "kappos2018",
            "icon": "🟠",
        })

    # ── (A) Pool pass-through / round-trip (Quesnelle; Kappos) ──
    passthrough = detect_pool_passthrough(tx, ctx, prevout)
    if passthrough["is_passthrough"]:
        pts = -25
        score += pts
        breakdown.append({
            "factor": "Pool pass-through (round-trip)",
            "detail": (
                "Valoarea transparenta de intrare se potriveste cu cea de iesire "
                f"prin pool ({passthrough['reason']}). Pool-ul nu a amestecat efectiv "
                "fondurile — senderul si receiverul pot fi legati prin potrivire de valoare."
            ),
            "points": pts,
            "source_key": "quesnelle2017",
            "icon": "🔴",
        })

    # ── Refolosire adresa transparenta (Kappos 2018) ─────────
    out_addresses = get_vout_addresses(ctx["vout"])
    in_addresses = prevout["input_addresses"]
    reused = sorted(set(in_addresses) & set(out_addresses))
    if reused:
        pts = -20
        score += pts
        breakdown.append({
            "factor": "Refolosire adresa transparenta",
            "detail": "Aceeasi adresa transparenta apare in input si output — change/self-transfer foarte linkabil",
            "points": pts,
            "source_key": "kappos2018",
            "icon": "🔴",
        })

    # ── (C) Sprout legacy: pool mic, de-anonimizabil (Quesnelle; Kappos) ──
    if ctx["has_sprout"]:
        pts = -12
        score += pts
        breakdown.append({
            "factor": "Sprout legacy (pool mic)",
            "detail": (
                "JoinSplit/Sprout detectat — pool-ul Sprout are anonymity set mic si "
                "linkability demonstrata empiric. Protocol depasit fata de Sapling/Orchard."
            ),
            "points": pts,
            "source_key": "quesnelle2017",
            "icon": "🟠",
        })

    # ── (D) Turnover proxy: tx singura shielded in bloc (Kappos 2018) ──
    if ctx["has_shielded"]:
        turnover = count_shielded_in_block(tx)
        if turnover["checked"] and turnover["is_only_shielded"]:
            pts = -8
            score += pts
            breakdown.append({
                "factor": "Turnover scazut (singura shielded in bloc)",
                "detail": (
                    f"Este singura tranzactie shielded din blocul ei ({turnover['block_txs']} tx in total). "
                    "Anonymity set-ul efectiv in fereastra acestui bloc este mic — sub dimensiunea "
                    "teoretica a pool-ului (Kappos: turnover scazut reduce anonimitatea reala)."
                ),
                "points": pts,
                "source_key": "kappos2018",
                "icon": "🟡",
            })

    # ── Fee / valueBalance fingerprint ───────────────────────
    fee_zat = estimate_public_fee_zat(tx, ctx, prevout)
    if fee_zat is not None and fee_zat > FEE_STANDARD_ZAT * 100:
        pts = -5
        score += pts
        breakdown.append({
            "factor": "Fee / value balance neobisnuit",
            "detail": f"Fee/valueBalance public foarte mare: {fee_zat} zatoshi — fingerprint posibil",
            "points": pts,
            "source_key": "kappos2018",
            "icon": "🟡",
        })

    # ── Factor informativ: hedging anonymity set pentru z→z pur ──
    # NU schimba scorul (points 0), dar il afisam mereu pentru tranzactiile
    # complet shielded, ca sa nu overclaimam anonimitatea.
    z_to_z_pure = ctx["has_shielded"] and not ctx["has_t_in"] and not ctx["has_t_out"]
    info_factor = None
    if z_to_z_pure:
        pool = "Orchard" if ctx["has_orchard"] else ("Sapling" if ctx["has_sapling"] else "Sprout")
        info_factor = {
            "factor": "Anonymity set efectiv",
            "detail": (
                f"Tranzactie complet shielded ({pool}). Scorul reflecta protectia "
                "CRIPTOGRAFICA a protocolului, NU anonymity set-ul empiric, care depinde "
                "de turnover-ul pool-ului si nu poate fi masurat exact din date publice."
            ),
            "points": 0,
            "source_key": "kappos2018",
            "icon": "🔵",
        }

    score = clamp(score, 0, 100)

    # Afisam doar factorii care schimba scorul (points != 0)...
    breakdown = [f for f in breakdown if f.get("points", 0) != 0]
    # ...plus factorul informativ de hedging pentru z→z (intentionat points 0).
    if info_factor:
        breakdown.append(info_factor)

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
        "fee_zat": fee_zat,
        "warnings": warnings,
        "bibliography": BIBLIOGRAPHY,
    }


# ── Extrage info relevante din tx ────────────────────────────
def extract_tx_info(tx: dict) -> dict:
    ctx = classify_tx(tx)
    prevout = get_prevout_info(tx)

    out_addresses = get_vout_addresses(ctx["vout"])
    in_addresses = prevout["input_addresses"]
    reused = sorted(set(in_addresses) & set(out_addresses))

    return {
        "txid":                    tx.get("txid"),
        "block_height":            tx.get("height"),
        "block_hash":              tx.get("blockhash"),
        "time":                    tx.get("time"),
        "version":                 tx.get("version"),
        "size_bytes":              tx.get("size"),
        "expiryheight":            tx.get("expiryheight"),
        "tx_type":                 ctx["tx_type"],
        "direction":               ctx["direction"],

        "vin_count":               len(ctx["vin"]),
        "vout_count":              len(ctx["vout"]),
        "vout_total_zat":          sum(get_value_zat(v) for v in ctx["vout"]),

        "transparent_addresses":   list(dict.fromkeys(in_addresses + out_addresses)),
        "transparent_in_addresses": in_addresses,
        "transparent_out_addresses": out_addresses,
        "same_tx_address_reuse":   len(reused) > 0,
        "reused_addresses":        reused,

        "shielded_spend_count":    len(ctx["vShieldedSpend"]),
        "shielded_output_count":   len(ctx["vShieldedOutput"]),
        "orchard_actions":         len(ctx["actions"]),
        "joinsplit_count":         len(ctx["vjoinsplit"]),

        "orchard_value_balance":   ctx["orchard"].get("valueBalance", 0),
        "orchard_value_balance_zat": orchard_value_balance_zat(tx),
        "sapling_value_balance_zat": sapling_value_balance_zat(tx),

        "uses_orchard":            ctx["has_orchard"],
        "uses_sapling":            ctx["has_sapling"],
        "uses_sprout":             ctx["has_sprout"],
        "has_shielded":            ctx["has_shielded"],
        "prevout_lookup_complete": prevout["complete"],
        "address_lookup_warnings": prevout["warnings"],
    }




def _round_value_zat(v):
    """True dacă valoarea (zatoshi) e „rotundă" (multiplu mare de 10^k)."""
    if v <= 0:
        return False
    for k in (8, 7, 6, 5):
        base = 10 ** k
        if v % base == 0:
            return True
    return False


def _spk_type(vout_item):
    spk = vout_item.get("scriptPubKey", {}) or {}
    return spk.get("type", "") or ""


def hop_interpretation_certainty(prev_tx, spent_vout_index):
    """
    p = certitudinea (0..1) că hopul e o legătură reală de proveniență, din
    setul COMPLET de euristici Blockchair. p=0.5 = ambiguitate maximă, p→1 =
    legătură certă. Returnează (p, evidence).
    """
    vin = prev_tx.get("vin", []) or []
    vout = prev_tx.get("vout", []) or []
    evidence = []
    weight = 0.0

    n_in = len(vin)
    n_out = len(vout)

    if n_in >= 2:
        weight += 1.0
        evidence.append("co-spending (mai multe inputuri = aceeași entitate)")

    if n_in >= 1 and n_out == 1:
        weight += 1.2
        evidence.append("sweep/consolidare (un singur output, fără change)")

    vals = [get_value_zat(v) for v in vout]

    if n_out == 2:
        r0, r1 = _round_value_zat(vals[0]), _round_value_zat(vals[1])
        if r0 != r1:
            weight += 0.8
            evidence.append("round value (un output rotund = plată, celălalt change)")

        a, b = sorted(vals)
        if a > 0:
            ratio = b / a
            if ratio >= 1000:
                weight += 1.0; evidence.append("raport valoric ≥1000x (change foarte clar)")
            elif ratio >= 250:
                weight += 0.8; evidence.append("raport valoric ≥250x")
            elif ratio >= 100:
                weight += 0.6; evidence.append("raport valoric ≥100x")
            elif ratio >= 25:
                weight += 0.4; evidence.append("raport valoric ≥25x")

        t0, t1 = _spk_type(vout[0]), _spk_type(vout[1])
        if t0 and t1 and t0 != t1:
            weight += 0.5
            evidence.append("script types diferite (change identificabil prin tip)")

    in_addrs = set()
    for v in vin:
        pv_txid = v.get("txid"); pv_n = v.get("vout")
        if not pv_txid or pv_n is None:
            continue
        pvt = get_raw_tx(pv_txid)
        if not pvt:
            continue
        try:
            in_addrs.update(get_vout_addresses([pvt.get("vout", [])[int(pv_n)]]))
        except Exception:
            pass
    out_addrs = set(get_vout_addresses(vout))
    if in_addrs & out_addrs:
        weight += 1.5
        evidence.append("address reuse (adresă comună input/output = change cert)")

    if n_in >= 3 and n_out >= 3:
        eq = len(set(vals)) <= max(1, n_out // 2)
        if eq:
            weight -= 2.0
            evidence.append("posibil CoinJoin (inputuri/outputuri multiple, valori egale) — ambiguitate")

    p = 0.5 + 0.49 * (2.0 / (1.0 + math.exp(-weight)) - 1.0)
    p = clamp(p, 0.5, 0.99)
    return p, evidence


def binary_entropy_bits(p):
    """H(p) = -p·log2(p) - (1-p)·log2(1-p). 0 la 1 bit."""
    p = clamp(p, 1e-9, 1 - 1e-9)
    return -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def hop_cost_bits(prev_tx, spent_vout_index):
    """C2: cost(hop) = H_interpretare + λ, în biți. Cost ≥ λ > 0 mereu."""
    p, evidence = hop_interpretation_certainty(prev_tx, spent_vout_index)
    h_interp = binary_entropy_bits(p)
    return h_interp + DEPTH_PENALTY, p, evidence


def zcash_goal(tx):
    """G1: clasifică o tranzacție ca stare-scop. (coinbase | shield | None)."""
    ctx = classify_tx(tx)
    vin = tx.get("vin", []) or []
    if vin and "coinbase" in vin[0]:
        return True, "coinbase"
    if ctx["direction"] in ("z_to_t", "mixed_both") and ctx["has_t_out"]:
        return True, "shield"
    if ctx["direction"] == "z_to_z":
        return True, "shield"
    return False, None


def transparent_successors(tx):
    """Succesorii transparenți: (prev_txid, prev_vout_index) pentru fiecare vin transparent."""
    succ = []
    for v in tx.get("vin", []) or []:
        if "coinbase" in v:
            continue
        pv_txid = v.get("txid")
        pv_n = v.get("vout")
        if pv_txid and pv_n is not None:
            succ.append((pv_txid, int(pv_n)))
    return succ


def _zcash_load(txid):
    """Încarcă meta pentru un nod A*: tx, tip, scop, succesori."""
    tx = get_raw_tx(txid)
    if not tx:
        return None
    ctx = classify_tx(tx)
    is_g, reason = zcash_goal(tx)
    return {
        "tx": tx,
        "ctx": ctx,
        "height": tx.get("height"),
        "is_goal": is_g,
        "goal_reason": reason,
        "direction": ctx["direction"],
        "tx_type": ctx["tx_type"],
        "vin_count": len(ctx["vin"]),
        "vout_count": len(ctx["vout"]),
        "successors": [] if is_g else transparent_successors(tx),
    }


def _astar_single_input(start_txid, first_succ, load, max_depth):
    """A* pornind din start_txid, primul pas restrâns la un singur input transparent."""
    g_score = {start_txid: 0.0}
    came_from = {}
    depth_of = {start_txid: 0}
    open_heap = [(0.0, 0.0, start_txid)]
    closed = set()
    goal_txid = None
    goal_reason = None
    dead_end = None
    dead_end_depth = -1
    dead_end_info = None

    def push_succ(parent_id, parent_meta, succ_list, depth, g_cur):
        for (pv_txid, pv_n) in succ_list:
            if pv_txid in closed:
                continue
            prev_tx = get_raw_tx(pv_txid)
            if not prev_tx:
                continue
            cost, p, evidence = hop_cost_bits(prev_tx, pv_n)
            tentative_g = g_cur + cost
            if pv_txid not in g_score or tentative_g < g_score[pv_txid]:
                smeta = load(pv_txid)
                if smeta is None:
                    continue
                h_src = 0.0 if (smeta["is_goal"] or not smeta["successors"]) else DEPTH_PENALTY
                g_score[pv_txid] = tentative_g
                depth_of[pv_txid] = depth + 1
                jump = None
                if parent_meta["height"] is not None and smeta["height"] is not None:
                    jump = parent_meta["height"] - smeta["height"]
                came_from[pv_txid] = {
                    "parent": parent_id,
                    "cost": round(cost, 4),
                    "p": round(p, 4),
                    "evidence": evidence,
                    "jump": jump,
                }
                heapq.heappush(open_heap, (tentative_g + h_src, tentative_g, pv_txid))

    while open_heap:
        f_cur, g_cur, current_id = heapq.heappop(open_heap)
        if current_id in closed:
            continue
        closed.add(current_id)
        meta = load(current_id)
        if meta is None:
            continue
        depth = depth_of.get(current_id, 0)

        if meta["is_goal"]:
            goal_txid = current_id
            goal_reason = meta["goal_reason"]
            break

        if current_id == start_txid:
            succ_list = [first_succ]
        else:
            succ_list = meta["successors"] if depth < max_depth else []

        if not succ_list:
            if depth > dead_end_depth:
                dead_end = current_id
                dead_end_depth = depth
               
                tx_here = meta.get("tx", {})
                vin_here = tx_here.get("vin", []) or []
                if depth >= max_depth and meta["successors"]:
                    why = "max_depth"          # avea succesori, dar am atins limita
                else:
                    why = "no_transparent_inputs"  # nu mai exista inputuri de urmarit
                dead_end_info = {
                    "txid": current_id,
                    "short": short_txid(current_id),
                    "depth": depth,
                    "why": why,
                    "direction": meta.get("direction"),
                    "tx_type": meta.get("tx_type"),
                    "is_goal_detected": meta.get("is_goal"),
                    "goal_reason": meta.get("goal_reason"),
                    "has_shielded": meta.get("ctx", {}).get("has_shielded"),
                    "vin_count": len(vin_here),
                    # Primele 3 intrari vin, brute, ca sa vedem formatul real.
                    "vin_sample": [
                        {
                            "has_coinbase_key": ("coinbase" in v),
                            "has_txid": ("txid" in v),
                            "has_vout": ("vout" in v),
                            "keys": sorted(list(v.keys()))[:8],
                        }
                        for v in vin_here[:3]
                    ],
                }
            continue

        push_succ(current_id, meta, succ_list, depth, g_cur)

    path = None
    if goal_txid is not None:
        path = [goal_txid]
        while path[-1] in came_from:
            path.append(came_from[path[-1]]["parent"])
        path.reverse()
    return path, came_from, g_score, goal_txid, goal_reason, dead_end, dead_end_info


def astar_zcash(start_txid, max_depth=ASTAR_MAX_DEPTH):
    """A* independent per input transparent; verdict pe cea mai slabă verigă spre coinbase."""
    _rawtx_cache.clear()
    start_meta = _zcash_load(start_txid)
    if start_meta is None:
        return {"error": "tx negăsită"}

    start_succ = start_meta["successors"]
    if not start_succ:
        return {
            "nodes": [{
                "txid": start_txid, "short": short_txid(start_txid),
                "height": start_meta["height"], "tx_type": start_meta["tx_type"],
                "direction": start_meta["direction"], "depth": 0,
                "is_start": True, "is_target": False, "goal_kind": None, "g_cost": 0.0,
            }],
            "edges": [],
            "goal_reached": False, "search_exhausted": False,
            "no_transparent_inputs": True,
            "total_cost": None, "depth": 0, "max_depth": max_depth,
            "inputs_total": 0, "inputs_reached_goal": 0,
            "verdict": "fully_shielded" if start_meta["ctx"]["has_shielded"] else "opaque",
            "note": ZCASH_ASTAR_NOTE,
        }

    nodes = [{
        "txid": start_txid, "short": short_txid(start_txid),
        "height": start_meta["height"], "tx_type": start_meta["tx_type"],
        "direction": start_meta["direction"], "depth": 0,
        "is_start": True, "is_target": False, "goal_kind": None, "g_cost": 0.0,
    }]
    edges = []
    seen = {start_txid}

    branches = []
    any_goal = False
    any_exhausted = False
    min_cost = None
    coinbase_branches = 0
    shield_branches = 0
    dead_end_diagnostics = []   # diagnostic per ramura care s-a oprit

    for succ in start_succ:
        path, came_from, g_score, goal_txid, goal_reason, dead_end, dead_end_info = \
            _astar_single_input(start_txid, succ, _zcash_load, max_depth)

        if path is None:
            branches.append({"goal_reached": False, "search_exhausted": dead_end is not None,
                             "total_cost": None, "goal_reason": None})
            if dead_end is not None:
                any_exhausted = True
            if dead_end_info is not None:
                dead_end_diagnostics.append(dead_end_info)
            continue

        any_goal = True
        bcost = round(g_score.get(goal_txid, 0.0), 4)
        if goal_reason == "coinbase":
            coinbase_branches += 1
        elif goal_reason == "shield":
            shield_branches += 1
        if goal_reason == "coinbase":
            if min_cost is None or bcost < min_cost:
                min_cost = bcost
        branches.append({"goal_reached": True, "search_exhausted": False,
                         "total_cost": bcost, "goal_reason": goal_reason})

        for i, txid in enumerate(path):
            if i == 0:
                continue
            m = _zcash_load(txid)
            is_goal_node = (txid == goal_txid)
            if txid not in seen:
                seen.add(txid)
                nodes.append({
                    "txid": txid, "short": short_txid(txid),
                    "height": m["height"] if m else None,
                    "tx_type": m["tx_type"] if m else "?",
                    "direction": m["direction"] if m else "?",
                    "depth": i,
                    "is_start": False,
                    "is_target": is_goal_node,
                    "goal_kind": (m["goal_reason"] if (m and is_goal_node) else None),
                    "g_cost": round(g_score.get(txid, 0.0), 4),
                })
            cf = came_from[txid]
            if not any(e["from"] == cf["parent"] and e["to"] == txid for e in edges):
                edges.append({
                    "from": cf["parent"], "to": txid,
                    "cost": cf["cost"], "p": cf["p"],
                    "evidence": cf["evidence"], "jump": cf["jump"],
                    "to_goal": (m["goal_reason"] if (m and is_goal_node) else None),
                })

    if not any_goal:
        return {
            "nodes": nodes, "edges": [],
            "goal_reached": False, "search_exhausted": any_exhausted,
            "total_cost": None, "depth": 0, "max_depth": max_depth,
            "inputs_total": len(start_succ), "inputs_reached_goal": 0,
            "coinbase_branches": 0, "shield_branches": shield_branches,
            "branches": branches,
            "dead_end_diagnostics": dead_end_diagnostics,
            "verdict": "search_exhausted" if any_exhausted else "opaque",
            "note": ZCASH_ASTAR_NOTE,
        }

    if coinbase_branches == 0 and shield_branches > 0:
        verdict = "shielded_protected"
    elif min_cost is not None and min_cost < 1.0:
        verdict = "weak"
    elif min_cost is not None and min_cost < 3.0:
        verdict = "medium"
    else:
        verdict = "opaque"

    return {
        "nodes": nodes,
        "edges": edges,
        "goal_reached": True,
        "search_exhausted": False,
        "total_cost": min_cost,
        "depth": max((n["depth"] for n in nodes), default=0),
        "max_depth": max_depth,
        "inputs_total": len(start_succ),
        "inputs_reached_goal": sum(1 for b in branches if b["goal_reached"]),
        "coinbase_branches": coinbase_branches,
        "shield_branches": shield_branches,
        "branches": branches,
        "dead_end_diagnostics": dead_end_diagnostics,
        "verdict": verdict,
        "note": ZCASH_ASTAR_NOTE,
    }


ZCASH_ASTAR_NOTE = (
    "A* trasează componenta TRANSPARENTĂ a tranzacției: pentru fiecare input "
    "transparent caută drumul de cost minim (incertitudine de interpretare "
    "cumulată, în biți) înapoi în timp, până la o origine coinbase SAU până la "
    "granița unui pool shielded (unde firul se rupe criptografic). Costul unui hop "
    "= entropia binară a deciziei change/plată (din euristicile Blockchair) + o "
    "penalizare de adâncime; euristica h=λ e o mărginire inferioară admisibilă, "
    "deci drumul e optim. Interpretare: a ajunge ieftin la un COINBASE = trasabil "
    "(rău); a ajunge la un SHIELD = fondurile intră sub protecție criptografică "
    "(bun) — opus față de coinbase. Un dead-end (input nerezolvabil) e căutare "
    "epuizată, nu o origine. Acestea sunt euristici probabilistice, NU dovezi: "
    "drumul e ipoteza de minimă rezistență a unui adversar optim pe partea "
    "transparentă, nu un flux confirmat. Componenta shielded rămâne opacă prin "
    "construcție și nu poate fi trasată."
)


@app.route("/api/txids", methods=["GET"])
def get_all_txids():
    con = get_db()
    rows = con.execute("SELECT txid, block_height FROM transactions ORDER BY block_height").fetchall()
    con.close()
    return jsonify({
        "count": len(rows),
        "transactions": [{"txid": r["txid"], "block_height": r["block_height"]} for r in rows],
    })


@app.route("/api/score/zcash/<txid>", methods=["GET"])
def get_score(txid):
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return jsonify({"error": "txid invalid"}), 400

    con = get_db()
    row = con.execute("SELECT txid, block_height FROM transactions WHERE txid = ?", (txid,)).fetchone()
    con.close()
    in_db = row is not None

    raw, err = zcash_cli("getrawtransaction", txid, "1")
    if err or not raw:
        return jsonify({"error": f"Tranzacția nu a fost găsită: {err}"}), 404

    try:
        tx = json.loads(raw)
    except json.JSONDecodeError:
        return jsonify({"error": "Răspuns invalid de la nod"}), 500

    return jsonify({
        "in_demo_db": in_db,
        "tx_info":    extract_tx_info(tx),
        "privacy":    calculate_score(tx),
        "astar_available": len(transparent_successors(tx)) > 0,
    })


@app.route("/api/random", methods=["GET"])
def random_tx():
    result, err = zcash_cli("getblockcount")
    if not result:
        return jsonify({"error": f"Nu pot citi blockcount: {err}"}), 503

    max_block = int(result)
    attempts = 0

    while True:
        attempts += 1
        height = rnd.randint(1, max_block)

        bhash, err = zcash_cli("getblockhash", str(height))
        if not bhash:
            continue

        block_raw, err = zcash_cli("getblock", bhash.strip(), "1")
        if not block_raw:
            continue

        try:
            block = json.loads(block_raw)
        except json.JSONDecodeError:
            continue

        txids = block.get("tx", [])
        non_cb = txids[1:] if len(txids) > 1 else []
        if not non_cb:
            continue

        txid = rnd.choice(non_cb)
        return jsonify({
            "txid": txid,
            "block_height": height,
            "attempts": attempts,
            "range": {"start": 1, "end": max_block},
        })


@app.route("/api/astar/zcash/<txid>", methods=["GET"])
def get_astar(txid):
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return jsonify({"error": "txid invalid"}), 400
    graph = astar_zcash(txid)
    if "error" in graph:
        return jsonify(graph), 404
    return jsonify(graph)


@app.route("/graph/zcash/<txid>", methods=["GET"])
def graph_page(txid):
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return Response("<h1>txid invalid</h1>", mimetype="text/html"), 400
    safe = html_lib.escape(txid)
    return Response(GRAPH_HTML.replace("__TXID__", safe), mimetype="text/html")


GRAPH_HTML = r"""<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Traseu A* — Privacy-O-Meter Zcash</title>
<style>
  :root {
    --gold: #ECB244; --bg: #faf9f7; --card: #fff; --border: #e7e3dd;
    --text: #1a1a18; --text2: #5f5e5a; --text3: #908d87;
    --green:#1D9E75; --green-bg:#E1F5EE; --green-tx:#085041;
    --yellow:#EF9F27; --yellow-bg:#FAEEDA; --yellow-tx:#633806;
    --red:#E24B4A; --red-bg:#FCEBEB; --red-tx:#501313;
    --shield:#5B6CB8; --shield-bg:#E7EAF7; --shield-tx:#262E55;
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text);
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; line-height:1.5; }
  .wrap { max-width: 1000px; margin: 0 auto; padding: 32px 20px 80px; }
  header { border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:28px; }
  .kicker { font-size:11px; letter-spacing:.1em; text-transform:uppercase; color:var(--gold); font-weight:600; }
  h1 { font-size:24px; margin:6px 0 4px; font-family:Georgia,serif; }
  .txid { font-family:ui-monospace,Menlo,monospace; font-size:12px; color:var(--text3); word-break:break-all; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; margin-bottom:20px; }
  .card h2 { font-size:12px; letter-spacing:.08em; text-transform:uppercase; color:var(--text3); margin:0 0 16px; font-weight:600; }
  .intro { font-size:13px; color:var(--text2); margin-bottom:18px; }
  .svg-scroll { width:100%; overflow-x:auto; overflow-y:hidden; border-radius:10px; }
  .svg-scroll svg { display:block; height:auto; }
  .ehit { cursor:help; }
  .scroll-hint { font-size:11px; color:var(--text3); margin:6px 0 0; }
  .legend { display:flex; gap:18px; flex-wrap:wrap; margin-top:14px; font-size:12px; color:var(--text2); }
  .legend span { display:inline-flex; align-items:center; gap:6px; }
  .dot { width:10px; height:10px; border-radius:50%; display:inline-block; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--text3); font-weight:600; }
  td.mono { font-family:ui-monospace,Menlo,monospace; font-size:12px; }
  .pill { display:inline-block; padding:2px 9px; border-radius:20px; font-size:12px; font-weight:500; }
  .verdict { padding:14px 16px; border-radius:12px; font-size:13px; line-height:1.55; }
  .disclaimer { margin-top:18px; font-size:11.5px; font-style:italic; color:var(--text3); border-top:1px solid var(--border); padding-top:14px; line-height:1.6; }
  .loading,.errbox { padding:50px 20px; text-align:center; color:var(--text2); }
  .errbox { color:var(--red-tx); background:var(--red-bg); border-radius:12px; }
  .spin { width:26px; height:26px; border:3px solid var(--border); border-top-color:var(--gold); border-radius:50%; animation:r .8s linear infinite; margin:0 auto 14px; }
  @keyframes r { to { transform:rotate(360deg); } }
  .btn { display:inline-block; margin-top:8px; font-size:12px; color:var(--gold); text-decoration:none; border:1px solid var(--gold); padding:6px 12px; border-radius:8px; cursor:pointer; background:none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="kicker">Privacy-O-Meter · Zcash</div>
    <h1>Traseu A* de trasabilitate (componenta transparentă)</h1>
    <div class="txid">tx __TXID__</div>
  </header>
  <div id="root">
    <div class="loading"><div class="spin"></div>Se calculează traseul A*… (apeluri RPC live, poate dura câteva secunde)</div>
  </div>
</div>
<script>
const TXID = "__TXID__";
const API = "";

function esc(s){ return String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[c])); }
function fmt(n){ return n==null?"?":Number(n).toLocaleString("ro-RO"); }
function fmtJump(j){ if(j==null) return "—"; const s=j<0?"înainte":"înapoi"; return "~"+fmt(Math.abs(j))+" blocuri "+s; }

function nodeStyle(n){
  if (n.is_start) return { dot:"var(--gold)", bg:"var(--card)", tx:"var(--text)", stroke:"var(--gold)" };
  if (n.goal_kind === "shield") return { dot:"var(--shield)", bg:"var(--shield-bg)", tx:"var(--shield-tx)", stroke:"var(--shield)" };
  if (n.goal_kind === "coinbase") return { dot:"#9b9893", bg:"#efece7", tx:"#5f5e5a", stroke:"#9b9893" };
  return { dot:"var(--text3)", bg:"var(--card)", tx:"var(--text)", stroke:"var(--border)" };
}

function buildSVG(nodes, edges){
  const nodeW=270, nodeH=86, rowGap=78, colGap=30, padX=30, padY=36;
  const byId={}; nodes.forEach(n=>byId[n.txid]=n);
  const children={}, hasParent={};
  edges.forEach(e=>{ if(!byId[e.from]||!byId[e.to])return; (children[e.from]=children[e.from]||[]).push(e.to); hasParent[e.to]=true; });
  let root = nodes.find(n=>n.is_start) || nodes.find(n=>!hasParent[n.txid]) || nodes[0];
  const sub={};
  function measure(t,seen){ if(seen.has(t))return 1; seen.add(t); const k=children[t]||[]; if(!k.length){sub[t]=1;return 1;} let w=0; k.forEach(c=>w+=measure(c,seen)); sub[t]=Math.max(1,w); return sub[t]; }
  measure(root.txid,new Set());
  const pos={}; let maxCol=0,maxRow=0;
  function place(t,colStart,row,seen){ if(seen.has(t))return; seen.add(t); const w=sub[t]||1; const c=colStart+w/2; pos[t]={col:c,row}; maxCol=Math.max(maxCol,c); maxRow=Math.max(maxRow,row); let cur=colStart; (children[t]||[]).forEach(ch=>{ const kw=sub[ch]||1; place(ch,cur,row+1,seen); cur+=kw; }); }
  place(root.txid,0,0,new Set());
  nodes.forEach(n=>{ if(!pos[n.txid]){ maxRow+=1; pos[n.txid]={col:0.5,row:maxRow}; maxCol=Math.max(maxCol,0.5);} });
  const colUnit=nodeW+colGap, rowUnit=nodeH+rowGap;
  const W=padX*2 + Math.max(1,Math.ceil(maxCol*2)/2)*colUnit + nodeW/2 + 60;
  const H=padY*2 + (maxRow+1)*nodeH + maxRow*rowGap;
  const cxOf=t=>padX+(pos[t].col-0.5)*colUnit+nodeW/2;
  const yTop=t=>padY+pos[t].row*rowUnit;
  const Wr=Math.round(W), Hr=Math.round(H);
  let s=`<svg width="${Wr}" height="${Hr}" viewBox="0 0 ${Wr} ${Hr}" xmlns="http://www.w3.org/2000/svg" role="img">`;
  s+=`<defs><marker id="arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L8,3 L0,6 Z" fill="var(--text3)"/></marker></defs>`;
  edges.forEach(e=>{
    if(!pos[e.from]||!pos[e.to])return;
    const x1=cxOf(e.from), y1=yTop(e.from)+nodeH, x2=cxOf(e.to), y2=yTop(e.to)-4, my=(y1+y2)/2;
    const col = e.to_goal==="shield" ? "var(--shield)" : (e.to_goal==="coinbase" ? "#9b9893" : "var(--text3)");
    s+=`<path d="M ${x1} ${y1} L ${x1} ${my} L ${x2} ${my} L ${x2} ${y2}" fill="none" stroke="${col}" stroke-width="2" marker-end="url(#arrow)" opacity="0.85"/>`;
    const ev = (e.evidence&&e.evidence.length) ? (" · " + e.evidence.join("; ")) : "";
    const costTxt = e.cost!=null ? ("cost "+Number(e.cost).toFixed(2)+" biți") : "";
    const pTxt = e.p!=null ? (" · certitudine p="+Number(e.p).toFixed(2)) : "";
    const jTxt = e.jump!=null ? (" · salt "+fmtJump(e.jump)) : "";
    s+=`<g class="ehit"><title>${esc(costTxt)}${esc(pTxt)}${esc(jTxt)}${esc(ev)}</title>`;
    s+=`<circle cx="${x2}" cy="${my}" r="6" fill="${col}" stroke="var(--card)" stroke-width="1.5"/></g>`;
  });
  nodes.forEach(n=>{
    if(!pos[n.txid])return;
    const st=nodeStyle(n);
    const x=cxOf(n.txid)-nodeW/2, y=yTop(n.txid);
    const hl = n.is_start || n.is_target;
    s+=`<rect x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="12" fill="${st.bg}" stroke="${st.stroke}" stroke-width="${hl?2:1}"${n.goal_kind?' stroke-dasharray="4 3"':''}/>`;
    s+=`<circle cx="${x+20}" cy="${y+24}" r="6" fill="${st.dot}"/>`;
    s+=`<text x="${x+36}" y="${y+28}" font-size="13" font-weight="600" font-family="ui-monospace,Menlo,monospace" fill="var(--text)">${esc(n.short)}</text>`;
    let tag = n.is_start?"tranzacția analizată"
            : n.goal_kind==="shield"?"graniță shield (firul se rupe criptografic)"
            : n.goal_kind==="coinbase"?"coinbase (origine de mining)"
            : "hop "+n.depth;
    s+=`<text x="${x+36}" y="${y+46}" font-size="10.5" fill="${st.tx}">${esc(tag)}</text>`;
    s+=`<text x="${x+20}" y="${y+68}" font-size="11" fill="var(--text2)">bloc ${fmt(n.height)} · ${esc(n.tx_type||"?")}</text>`;
    if(n.g_cost!=null){
      s+=`<rect x="${x+nodeW-74}" y="${y+14}" width="60" height="22" rx="11" fill="${st.bg}" stroke="${st.stroke}" stroke-width="0.5"/>`;
      s+=`<text x="${x+nodeW-44}" y="${y+29}" font-size="11" font-weight="600" fill="${st.tx}" text-anchor="middle">${Number(n.g_cost).toFixed(2)}b</text>`;
    }
  });
  s+=`</svg>`; return s;
}

function render(g){
  const { nodes, edges, depth, max_depth, verdict, note, total_cost,
          inputs_total, inputs_reached_goal, coinbase_branches, shield_branches } = g;
  const root=document.getElementById("root");
  let h="";

  h+=`<div class="card"><h2>Suprafața de atac transparentă — A* per input</h2>`;
  h+=`<div class="intro">Pentru fiecare input <b>transparent</b> rulez o căutare A* independentă, care găsește drumul de <b>cost minim</b> înapoi în timp până la o origine <b>coinbase</b> sau până la <b>granița unui pool shielded</b> (unde firul se rupe criptografic). Costul unui hop = incertitudinea de interpretare change/plată (euristici Blockchair) + penalizare de adâncime, în biți. Componenta shielded rămâne opacă prin construcție. Estimare probabilistică, nu o identificare.</div>`;
  h+=`<div class="svg-scroll">`+buildSVG(nodes,edges)+`</div>`;
  const branchMax=(()=>{ const c={}; edges.forEach(e=>c[e.from]=(c[e.from]||0)+1); return Object.values(c).reduce((a,b)=>Math.max(a,b),0); })();
  if(branchMax>=3) h+=`<div class="scroll-hint">↔ Diagramă lată (${branchMax} ramuri dintr-un nod) — derulează orizontal.</div>`;
  h+=`<div class="legend">
    <span><i class="dot" style="background:var(--gold)"></i> tranzacția analizată</span>
    <span><i class="dot" style="background:var(--shield)"></i> graniță shield (protecție criptografică)</span>
    <span><i class="dot" style="background:#9b9893"></i> coinbase (origine de mining)</span>
  </div></div>`;

  if(total_cost!=null){
    const cc = total_cost<1.0?"var(--red-tx)":(total_cost<3.0?"var(--yellow-tx)":"var(--green-tx)");
    const cb = total_cost<1.0?"var(--red-bg)":(total_cost<3.0?"var(--yellow-bg)":"var(--green-bg)");
    h+=`<div class="card"><h2>Cost A* — cea mai slabă verigă spre o origine</h2>`;
    h+=`<div style="display:flex;gap:20px;flex-wrap:wrap;align-items:center">`;
    h+=`<div style="font-size:30px;font-weight:700;color:${cc};background:${cb};padding:8px 18px;border-radius:14px">${Number(total_cost).toFixed(2)} <span style="font-size:14px;font-weight:500">biți</span></div>`;
    h+=`<div style="font-size:13px;color:var(--text2);line-height:1.55;flex:1;min-width:220px">Cel mai ieftin drum spre un <b>coinbase</b> (origine trasabilă), peste toate inputurile transparente. Ramurile care se opresc la un <b>shield</b> nu sunt slăbiciuni — sunt protecție criptografică — deci nu intră în veriga slabă. ${inputs_reached_goal} din ${inputs_total} inputuri au atins un capăt · ${coinbase_branches||0} la coinbase, ${shield_branches||0} la shield.</div>`;
    h+=`</div></div>`;
  }

  let vbg,vtx,vbd,vmsg;
  if(verdict==="shielded_protected"){
    vbg="var(--shield-bg)"; vtx="var(--shield-tx)"; vbd="var(--shield)";
    vmsg=`Toate ramurile transparente se opresc la granița unui pool shielded — fondurile intră sub protecție criptografică pe fiecare cale. Niciun drum nu ajunge la o origine vizibilă. Acesta e un rezultat PUTERNIC de confidențialitate: dincolo de shield, adversarul nu poate trece.`;
  } else if(verdict==="weak"){
    vbg="var(--red-bg)"; vtx="var(--red-tx)"; vbd="var(--red)";
    vmsg=`Cel puțin un input are un drum IEFTIN (${total_cost!=null?Number(total_cost).toFixed(2):"?"} biți) până la o origine coinbase, cu hopuri ușor de interpretat (change/plată clare). Acea ramură e veriga slabă — partea transparentă e trasabilă până la sursă.`;
  } else if(verdict==="medium"){
    vbg="var(--yellow-bg)"; vtx="var(--yellow-tx)"; vbd="var(--yellow)";
    vmsg=`Cea mai ieftină ramură spre coinbase costă ${total_cost!=null?Number(total_cost).toFixed(2):"?"} biți. Partea transparentă e trasabilă, dar cu o oarecare ambiguitate de interpretare pe drum. Zonă de mijloc.`;
  } else if(verdict==="fully_shielded"){
    vbg="var(--shield-bg)"; vtx="var(--shield-tx)"; vbd="var(--shield)";
    vmsg=`Tranzacția nu are inputuri transparente de trasat — componenta e complet shielded. Nu există suprafață de atac transparentă. Confidențialitate maximă pentru partea de inputuri.`;
  } else {
    vbg="var(--green-bg)"; vtx="var(--green-tx)"; vbd="var(--green)";
    vmsg=`Chiar și cea mai slabă verigă transparentă e SCUMPĂ${total_cost!=null?" ("+Number(total_cost).toFixed(2)+" biți)":""} sau inexistentă. Drumurile spre origine necesită învingerea unei incertitudini mari de interpretare. Partea transparentă e robustă la trasare.`;
  }
  h+=`<div class="card"><h2>Concluzia analizei</h2><div class="verdict" style="background:${vbg};color:${vtx};border-left:3px solid ${vbd}">${esc(vmsg)}</div></div>`;

  h+=`<div class="card"><h2>Detalii noduri</h2><table><thead><tr><th>#</th><th>Tranzacție</th><th>Bloc</th><th>Tip</th><th>Rol</th><th>g(n) biți</th></tr></thead><tbody>`;
  nodes.forEach((n,i)=>{
    const role = n.is_start?"start":(n.goal_kind==="shield"?"scop·shield":(n.goal_kind==="coinbase"?"scop·coinbase":"hop "+n.depth));
    h+=`<tr><td>${i}<div style="font-size:10px;color:var(--text3)">${esc(role)}</div></td>
      <td class="mono">${esc(n.short)}</td><td>${fmt(n.height)}</td>
      <td style="font-size:11px">${esc(n.tx_type||"?")}</td>
      <td style="font-size:11px">${esc(role)}</td>
      <td>${n.g_cost==null?"—":Number(n.g_cost).toFixed(2)}</td></tr>`;
  });
  h+=`</tbody></table><div style="font-size:11px;color:var(--text3);margin-top:8px">g(n) = incertitudine de interpretare cumulată (biți) de la start la nodul n, pe drumul optim.</div></div>`;

  if(edges.length){
    h+=`<div class="card"><h2>Hopuri: cost, certitudine și dovezi euristice</h2><table><thead><tr><th>Hop</th><th>De la → la</th><th>Cost (biți)</th><th>p</th><th>Euristici care au clarificat hopul</th></tr></thead><tbody>`;
    edges.forEach((e,i)=>{
      const fn=nodes.find(n=>n.txid===e.from), tn=nodes.find(n=>n.txid===e.to);
      const ev = (e.evidence&&e.evidence.length)?e.evidence.join("; "):"—";
      h+=`<tr><td>${i+1}</td><td class="mono">${esc(fn?fn.short:"?")} → ${esc(tn?tn.short:"?")}</td>
        <td>${e.cost==null?"—":Number(e.cost).toFixed(2)}</td>
        <td>${e.p==null?"—":Number(e.p).toFixed(2)}</td>
        <td style="font-size:11px;color:var(--text2)">${esc(ev)}</td></tr>`;
    });
    h+=`</tbody></table><div style="font-size:11px;color:var(--text3);margin-top:8px">Cost = H_binară(p)+λ, unde p = certitudinea că hopul e o legătură reală (din euristicile Blockchair). p mare → cost mic → ușor de trasat.</div></div>`;
  }

  h+=`<div class="card"><div class="disclaimer">${esc(note||"")}</div></div>`;
  root.innerHTML=h;
}

fetch(`${API}/api/astar/zcash/${TXID}`)
  .then(r=>r.json().then(d=>({ok:r.ok,d})))
  .then(({ok,d})=>{
    if(!ok||d.error){ document.getElementById("root").innerHTML=`<div class="errbox">Nu am putut calcula traseul A*:<br>${esc(d.error||"eroare")}</div>`; return; }
    if(d.no_transparent_inputs || d.goal_reached===false){
      const root=document.getElementById("root");
      let hh=`<div class="card"><h2>Rezultat A*</h2>`;
      if(d.no_transparent_inputs){
        hh+=`<div class="verdict" style="background:var(--shield-bg);color:var(--shield-tx);border-left:3px solid var(--shield)">Tranzacția nu are inputuri transparente de trasat — componenta de inputuri e complet shielded. Nu există suprafață de atac transparentă; confidențialitatea inputurilor e protejată criptografic.</div>`;
      } else if(d.search_exhausted){
        hh+=`<div class="verdict" style="background:#f3f1ec;color:var(--text2);border-left:3px solid #9b9893">A* a ajuns la un <b>dead-end</b>: a urcat înapoi prin lanțul transparent până la o tranzacție din care nu a mai putut extrage niciun input transparent de urmărit, fără să fi atins între timp o origine coinbase sau o graniță shield. Rezultat neconcludent pentru acea ramură — vezi diagnosticul de mai jos pentru cauza exactă.</div>`;
      } else {
        hh+=`<div class="verdict" style="background:var(--green-bg);color:var(--green-tx);border-left:3px solid var(--green)">A* a explorat până la adâncimea maximă (${esc(String(d.max_depth))}) fără să atingă o origine. Partea transparentă nu poate fi trasată până la o sursă vizibilă în această limită.</div>`;
      }
      hh+=`<div style="margin-top:14px;font-size:12px;color:var(--text2)">Start: <span class="mono">${esc(d.nodes[0].short)}</span> · bloc ${fmt(d.nodes[0].height)} · ${esc(d.nodes[0].tx_type||"?")}</div>`;
      hh+=`</div>`;

      // ── Panou de diagnostic: de ce s-a oprit A* ──
      if(d.dead_end_diagnostics && d.dead_end_diagnostics.length){
        hh+=`<div class="card"><h2>Diagnostic dead-end — nodul de oprire</h2>`;
        d.dead_end_diagnostics.forEach((dd,idx)=>{
          const whyTxt = dd.why==="max_depth"
            ? "a atins adâncimea maximă (mai avea succesori, dar limita a fost depășită)"
            : "nu mai are inputuri transparente de urmărit (transparent_successors gol)";
          // Semnal de coinbase nedetectat: tx fara txid pe inputuri, fara cheie coinbase recunoscută
          const sample = dd.vin_sample||[];
          const looksCoinbase = sample.some(v=>!v.has_txid && !v.has_coinbase_key) || (dd.vin_count===0);
          hh+=`<div style="margin-bottom:14px;padding:12px 14px;background:#f7f5f0;border-radius:10px;border-left:3px solid #9b9893">`;
          hh+=`<div style="font-size:13px;margin-bottom:6px"><b>Nod #${idx+1}:</b> <span class="mono">${esc(dd.short)}</span> la adâncimea ${dd.depth}</div>`;
          hh+=`<div style="font-size:12px;color:var(--text2);line-height:1.6">`;
          hh+=`Motiv: ${esc(whyTxt)}<br>`;
          hh+=`Clasificare: <b>${esc(dd.tx_type||"?")}</b> (direction=${esc(dd.direction||"?")}) · detectat ca scop: ${dd.is_goal_detected?("DA ("+esc(dd.goal_reason||"")+")"):"NU"} · shielded: ${dd.has_shielded?"DA":"NU"}<br>`;
          hh+=`Inputuri (vin): ${dd.vin_count}`;
          if(sample.length){
            hh+=`<div style="margin-top:8px;font-family:ui-monospace,Menlo,monospace;font-size:11px;background:#fff;border:1px solid var(--border);border-radius:8px;padding:8px">`;
            sample.forEach((v,i)=>{
              hh+=`vin[${i}]: coinbase=${v.has_coinbase_key} · txid=${v.has_txid} · vout=${v.has_vout} · chei=[${esc((v.keys||[]).join(", "))}]<br>`;
            });
            hh+=`</div>`;
          }
          if(looksCoinbase){
            hh+=`<div style="margin-top:10px;padding:8px 10px;background:var(--yellow-bg);color:var(--yellow-tx);border-radius:8px;font-size:11.5px"><b>Probabil un COINBASE nedetectat:</b> inputurile nu au câmp <code>txid</code> și nici cheia <code>coinbase</code> recunoscută în formatul așteptat. A* ar fi trebuit să-l marcheze ca origine coinbase (trasabil), nu ca dead-end. Aceasta confirmă ipoteza — soluția e detecție de coinbase mai robustă.</div>`;
          }
          hh+=`</div></div>`;
        });
        hh+=`</div>`;
      }

      hh+=`<div class="card"><div class="disclaimer">${esc(d.note||"")}</div></div>`;
      root.innerHTML=hh; return;
    }
    render(d);
  })
  .catch(err=>{ document.getElementById("root").innerHTML=`<div class="errbox">Eroare de rețea: ${esc(err.message)}<br><button class="btn" onclick="location.reload()">Reîncearcă</button></div>`; });
</script>
</body>
</html>
"""


@app.route("/api/health", methods=["GET"])
def health():
    try:
        con = get_db()
        count = con.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        con.close()
        db_ok = True
    except Exception:
        db_ok = False
        count = 0

    result, err = zcash_cli("getblockcount")
    node_ok = result is not None

    return jsonify({
        "db":     {"ok": db_ok, "tx_count": count},
        "node":   {"ok": node_ok, "blockcount": result if node_ok else None, "error": err},
        "status": "ok" if db_ok and node_ok else "degraded",
    })


if __name__ == "__main__":
    print("🚀 Privacy-O-Meter Zcash API pornit pe http://localhost:5004")
    print(f"   DB:   {DB_PATH}")
    print(f"   Node: {ZCASH_CLI} {NETWORK}")
    print(f"   Graf A*: http://localhost:5004/graph/zcash/<txid>")
    app.run(debug=True, host="0.0.0.0", port=5004)
