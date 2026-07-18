#!/usr/bin/env python3
"""
Privacy-O-Meter Dash — Flask API

Folosire:
  ./dashd -testnet -daemon
  python3 app.py

Endpoint-uri:
  GET /api/health
  GET /api/random
  GET /api/txids
  GET /api/score/dash/<txid>
"""

from flask import Flask, jsonify, Response
from flask_cors import CORS
import sqlite3
import json
import random as rnd
import subprocess
import heapq
import itertools
import math
import html as html_lib
from collections import Counter

app = Flask(__name__)
CORS(app)

DB_PATH  = "dash.db"
DASH_CLI = "./dash-cli"
NETWORK  = "-testnet"

DUFF_PER_DASH = 100_000_000

# Denominatii PrivateSend / CoinJoin in duff:
# 0.001, 0.01, 0.1, 1, 10 DASH
PRIVATESEND_DENOMS = {
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
}

TX_TYPES = {
    0: "Standard",
    1: "MN Registration",
    2: "MN Update Service",
    3: "MN Update Registrar",
    4: "MN Revoke",
    5: "Coinbase",
    6: "Quorum Commitment",
    7: "Asset Lock",
    8: "Asset Unlock",
}


BIBLIOGRAPHY = {
    "meiklejohn2013": {
        "ref": "Meiklejohn et al. (2013)",
        "title": "A Fistful of Bitcoins: Characterizing Payments Among Men with No Names",
        "venue": "IMC 2013",
    },
    "androulaki2013": {
        "ref": "Androulaki et al. (2013)",
        "title": "Evaluating User Privacy in Bitcoin",
        "venue": "Financial Cryptography 2013",
    },
    "moser2013": {
        "ref": "Möser, Böhme & Breuker (2013/2014)",
        "title": "An Inquiry into Money Laundering Tools in the Bitcoin Ecosystem (taint/poison/haircut analysis)",
        "venue": "APWG eCrime 2013",
    },
    "maxwell2013": {
        "ref": "Maxwell (2013)",
        "title": "CoinJoin: Bitcoin privacy for the real world",
        "venue": "bitcointalk.org",
    },
}


# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────

def clamp(value, low, high):
    return max(low, min(high, value))


def dash_cli(*args):
    cmd = [DASH_CLI, NETWORK] + list(args)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return None, "dash-cli timeout"

    if result.returncode != 0:
        return None, result.stderr.strip() or result.stdout.strip()

    return result.stdout.strip(), None


def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def get_value_duff(obj):
    if not isinstance(obj, dict):
        return 0

    if obj.get("valueSat") is not None:
        return int(obj.get("valueSat") or 0)

    if obj.get("value") is not None:
        return int(round(float(obj.get("value") or 0) * DUFF_PER_DASH))

    return 0


def get_spk_addresses(script_pub_key):
    if not isinstance(script_pub_key, dict):
        return []

    addresses = []

    if isinstance(script_pub_key.get("address"), str):
        addresses.append(script_pub_key.get("address"))

    if isinstance(script_pub_key.get("addresses"), list):
        addresses.extend(script_pub_key.get("addresses", []))

    return list(dict.fromkeys(a for a in addresses if a))


def get_vout_addresses(vout):
    addresses = []
    for out in vout or []:
        addresses.extend(get_spk_addresses(out.get("scriptPubKey", {})))
    return list(dict.fromkeys(addresses))


def is_coinbase_tx(tx):
    vin = tx.get("vin", []) or []
    return bool(vin and "coinbase" in vin[0])


def clean_vout(tx):
    return [
        v for v in (tx.get("vout", []) or [])
        if v.get("scriptPubKey", {}).get("type") != "nulldata"
    ]


def get_prevout_info(tx):
    """
    Rezolva inputurile transparente din prevout-uri.
    Nu necesita address index. Are nevoie de txindex=1 pentru getrawtransaction.
    """
    input_addresses = []
    total_in_sat = 0
    warnings = []
    complete = True

    for vin in tx.get("vin", []) or []:
        if "coinbase" in vin:
            continue

        # Unele RPC-uri includ deja valueSat/address in vin.
        if vin.get("valueSat") is not None:
            total_in_sat += int(vin.get("valueSat") or 0)

        if vin.get("address"):
            input_addresses.append(vin.get("address"))

        if vin.get("valueSat") is not None and vin.get("address"):
            continue

        prev_txid = vin.get("txid")
        prev_n = vin.get("vout")

        if not prev_txid or prev_n is None:
            continue

        raw, err = dash_cli("getrawtransaction", prev_txid, "1")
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

        if vin.get("valueSat") is None:
            total_in_sat += get_value_duff(prev_vout)

        if not vin.get("address"):
            input_addresses.extend(get_vout_addresses([prev_vout]))

    return {
        "input_addresses": list(dict.fromkeys(a for a in input_addresses if a)),
        "total_in_sat": total_in_sat,
        "complete": complete,
        "warnings": warnings,
    }


# ─────────────────────────────────────────────────────────────
# CoinJoin / PrivateSend analysis
# ─────────────────────────────────────────────────────────────

def analyze_coinjoin(tx, real_vout, prevout):
    vin = tx.get("vin", []) or []

    input_values = []
    for vin_item in vin:
        if "coinbase" in vin_item:
            continue

        value = get_value_duff(vin_item)
        if value > 0:
            input_values.append(value)

    output_values = [
        get_value_duff(v)
        for v in real_vout
        if get_value_duff(v) > 0
    ]

    denom_outputs = [v for v in output_values if v in PRIVATESEND_DENOMS]
    denom_inputs = [v for v in input_values if v in PRIVATESEND_DENOMS]

    output_counts = Counter(denom_outputs)
    input_counts = Counter(denom_inputs)

    best_denom = None
    best_out_count = 0

    for denom, count in output_counts.items():
        if count > best_out_count:
            best_denom = denom
            best_out_count = count

    matching_inputs = input_counts.get(best_denom, 0) if best_denom else 0

    input_count = len(vin)

    # Detectie buna:
    # 3+ inputuri, 3+ outputuri egale, denominatie standard, si inputuri denominate.
    is_coinjoin = (
        input_count >= 3
        and best_denom is not None
        and best_out_count >= 3
        and (matching_inputs >= 3 or len(denom_inputs) >= 3)
    )

    # Fallback pentru RPC-uri unde input valueSat lipseste:
    # detectie mai slaba bazata pe outputuri egale.
    weak_coinjoin = (
        not is_coinjoin
        and input_count >= 3
        and best_denom is not None
        and best_out_count >= 3
        and len(input_values) == 0
    )

    if weak_coinjoin:
        is_coinjoin = True

    anonymity_set = best_out_count if is_coinjoin else 0

    estimated_rounds = 0
    if is_coinjoin:
        estimated_rounds = clamp(input_count // max(1, best_out_count), 1, 16)

    non_denom_outputs = []
    if best_denom is not None:
        non_denom_outputs = [
            v for v in output_values
            if v > 0 and v != best_denom
        ]

    return {
        "is_coinjoin": is_coinjoin,
        "weak_coinjoin": weak_coinjoin,
        "denomination_duff": best_denom,
        "matching_outputs": best_out_count,
        "matching_inputs": matching_inputs,
        "anonymity_set": anonymity_set,
        "estimated_rounds": estimated_rounds,
        "input_values_available": len(input_values) > 0,
        "input_values": input_values,
        "output_values": output_values,
        "non_denom_outputs": non_denom_outputs,
    }


def detect_change_output(tx, real_vout, cj):
    values = [get_value_duff(v) for v in real_vout if get_value_duff(v) > 0]

    if len(values) < 2:
        return {
            "has_change": False,
            "change_values": [],
            "reason": "Prea putine outputuri pentru change detection",
        }

    # Pentru CoinJoin: orice output in afara denominatiei principale poate fi fingerprint.
    if cj["is_coinjoin"] and cj["denomination_duff"]:
        non_denom = [
            v for v in values
            if v != cj["denomination_duff"]
        ]
        return {
            "has_change": len(non_denom) > 0,
            "change_values": non_denom,
            "reason": "Outputuri in afara denominatiei principale CoinJoin",
        }

    sorted_values = sorted(values)

    # Pentru transparent normal: output foarte mic fata de cel mai mare.
    if sorted_values[0] < sorted_values[-1] * 0.10:
        return {
            "has_change": True,
            "change_values": [sorted_values[0]],
            "reason": "Cel mai mic output este sub 10% din cel mai mare output",
        }

    return {
        "has_change": False,
        "change_values": [],
        "reason": "Nu exista change evident dupa euristicile folosite",
    }


def detect_address_reuse(input_addresses, output_addresses):
    reused = sorted(set(input_addresses) & set(output_addresses))
    return {
        "has_reuse": len(reused) > 0,
        "reused_addresses": reused,
    }


def analyze_scripts(real_vout):
    script_types = []
    for v in real_vout:
        script_types.append(v.get("scriptPubKey", {}).get("type", "unknown"))

    counts = Counter(script_types)

    return {
        "script_types": sorted(set(script_types)),
        "script_type_counts": dict(counts),
    }


def estimate_fee_sat(tx, real_vout, prevout):
    if not prevout["complete"] or prevout["total_in_sat"] <= 0:
        return None

    total_out = sum(get_value_duff(v) for v in real_vout)
    fee = prevout["total_in_sat"] - total_out

    if fee < 0:
        return None

    return fee




ASTAR_MAX_DEPTH = 8          # cate hops backward urmarim
ASTAR_MAX_NODES = 400        # plafon de noduri explorate (siguranta vs RPC flood)
ASTAR_MIN_HOP_COST = 1       # costul minim al unui hop (folosit in euristica h)


def _tx_anonymity_cost(raw_tx):
    """
    Costul de traversare al unui hop catre tranzactia raw_tx, in biti.

    Hop transparent simplu = 1 (cost de baza, un pas in graf).
    Hop printr-un CoinJoin   = 1 + log2(anonymity_set).

    Folosim log2 pentru ca anonymity set-ul ofera incertitudine LOGARITMICA,
    nu liniara: un mix cu 16 outputuri egale adauga log2(16) = 4 biti de
    incertitudine pe care un adversar trebuie sa ii invinga, nu 16. Aceasta
    e aceeasi unitate (biti Shannon) ca la costul ring entropy din Monero,
    pastrand coerenta teoretica intre cele doua analize.

    Admisibilitatea euristicii h se bazeaza pe acest cost: costul minim al
    oricarui hop ramane 1 (cazul transparent, sau CoinJoin degenerat cu
    anonymity_set=1, unde log2(1)=0). De aceea h(n) = 1 pentru orice nod
    ne-scop (aflat la >=1 hop de scop) este o margine inferioara reala a
    costului ramas si nu supraestimeaza niciodata.
    """
    try:
        real_vout = clean_vout(raw_tx)
        # prevout gol: analyze_coinjoin tolereaza lipsa valorilor de input
        cj = analyze_coinjoin(raw_tx, real_vout, {"total_in_sat": 0})
    except Exception:
        return ASTAR_MIN_HOP_COST, None

    if cj.get("is_coinjoin"):
        anon = max(1, int(cj.get("anonymity_set", 0) or 0))
        cost = ASTAR_MIN_HOP_COST + math.log2(anon)
        return round(cost, 4), cj
    return ASTAR_MIN_HOP_COST, cj


def _fetch_tx(txid):
    """Citeste o tranzactie raw decoded din nod (necesita txindex=1)."""
    raw, err = dash_cli("getrawtransaction", txid, "1")
    if err or not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _node_addresses(raw_tx):
    """Toate adresele output ale unei tranzactii (pentru detectie reuse)."""
    return set(get_vout_addresses(clean_vout(raw_tx)))


def astar_taint_trace(start_txid, start_tx,
                      max_depth=ASTAR_MAX_DEPTH,
                      max_nodes=ASTAR_MAX_NODES):
    """
    Taint tracing cu A* pornind din start_tx, mergand inapoi prin prevout-uri.

    Returneaza dict:
      {
        "reachable": bool,            # s-a gasit un capat deanonimizat?
        "goal_type": str or None,     # "coinbase" | "address_reuse" | None
        "path_cost": float or None,   # g(goal) — costul total al drumului
        "hops": int or None,          # numarul de hops pana la goal
        "coinjoins_crossed": int,     # cate CoinJoin-uri a traversat drumul
        "path": [txid, ...],          # drumul de tranzactii
        "nodes_explored": int,        # eficienta A*
        "rpc_calls": int,
        "stop_reason": str,           # "goal" | "max_depth" | "max_nodes" | "exhausted"
        "txindex_ok": bool,
      }
    """
    meta = {
        "reachable": False,
        "goal_type": None,
        "path_cost": None,
        "hops": None,
        "coinjoins_crossed": 0,
        "path": [],
        "nodes_explored": 0,
        "rpc_calls": 0,
        "stop_reason": "exhausted",
        "txindex_ok": True,
    }

   
    start_outputs = _node_addresses(start_tx)

    
    counter = itertools.count()
    heap = []

    # Nodul de start are g=0. h = 0 (nu stim distanta, optimist admisibil).
    h0 = 0
    heapq.heappush(heap, (h0, 0, next(counter), start_txid, 0,
                          start_tx, [start_txid], 0))

    visited = set()

    while heap:
        f, g, _, txid, depth, raw_tx, path, coinjoins = heapq.heappop(heap)

        if txid in visited:
            continue
        visited.add(txid)
        meta["nodes_explored"] += 1

        # Plafon de siguranta pe noduri explorate.
        if meta["nodes_explored"] > max_nodes:
            meta["stop_reason"] = "max_nodes"
            break

        # ── Test GOAL 1: coinbase atins ─────────────────────────
        # (cu exceptia nodului de start, care prin definitie nu e coinbase)
        if depth > 0 and is_coinbase_tx(raw_tx):
            meta.update({
                "reachable": True,
                "goal_type": "coinbase",
                "path_cost": round(g, 4),
                "hops": depth,
                "coinjoins_crossed": coinjoins,
                "path": path,
                "stop_reason": "goal",
            })
            return meta

        # ── Test GOAL 2: address reuse ──────────────────────────
        # Daca o adresa output a acestui nod coincide cu o adresa output
        # a tranzactiei de start, moneda poate fi corelata → deanonimizare.
        if depth > 0:
            here_outputs = _node_addresses(raw_tx)
            shared = start_outputs & here_outputs
            if shared:
                meta.update({
                    "reachable": True,
                    "goal_type": "address_reuse",
                    "path_cost": round(g, 4),
                    "hops": depth,
                    "coinjoins_crossed": coinjoins,
                    "path": path,
                    "stop_reason": "goal",
                })
                meta["reused_addresses"] = sorted(shared)
                return meta

        # ── Limita de adancime ──────────────────────────────────
        if depth >= max_depth:
            continue

        # ── Expandare: urmam prevout-urile (inputurile) ─────────
        for vin in raw_tx.get("vin", []) or []:
            if "coinbase" in vin:
                cb_g = g + ASTAR_MIN_HOP_COST
                cb_id = f"__coinbase__{next(counter)}"
                heapq.heappush(heap, (
                    cb_g + 0.0, cb_g, next(counter), cb_id, depth + 1,
                    {"vin": [{"coinbase": "x"}], "vout": []},  # nod coinbase sintetic
                    path + ["coinbase"], coinjoins,
                ))
                continue

            prev_txid = vin.get("txid")
            if not prev_txid or prev_txid in visited:
                continue

            prev_tx = _fetch_tx(prev_txid)
            meta["rpc_calls"] += 1

            if prev_tx is None:
                # Nu putem citi prevout-ul (poate txindex lipseste pe acel tx).
                meta["txindex_ok"] = False
                continue

            # Cost de traversare al hop-ului catre prev_tx.
            hop_cost, cj = _tx_anonymity_cost(prev_tx)
            new_g = g + hop_cost
            new_coinjoins = coinjoins + (1 if (cj and cj.get("is_coinjoin")) else 0)

           
            h = 0.0 if is_coinbase_tx(prev_tx) else ASTAR_MIN_HOP_COST
            new_f = new_g + h

            heapq.heappush(heap, (
                new_f, new_g, next(counter), prev_txid, depth + 1,
                prev_tx, path + [prev_txid], new_coinjoins,
            ))

    # Daca am iesit din loop fara goal:
    if meta["stop_reason"] == "exhausted" and meta["nodes_explored"] >= 1:
        # Distingem intre "am atins max_depth peste tot" si "graf epuizat".
        meta["stop_reason"] = "max_depth"

    return meta


def score_taint(taint):
    """
    Transforma rezultatul A* taint tracing intr-un factor de scoring.
    Returneaza (pts, detail, icon, astar_meta_dict).

    Logica:
      - reachable cu cost mic + putine hops → trasabil → penalizare mare
      - reachable cu cost mare (multe CoinJoin-uri traversate) → mai privat
      - unreachable → cel mai privat (taint-ul nu ajunge la un capat cunoscut)
    """
    astar_meta = {
        "reachable": taint.get("reachable"),
        "goal_type": taint.get("goal_type"),
        "path_cost": taint.get("path_cost"),
        "hops": taint.get("hops"),
        "coinjoins_crossed": taint.get("coinjoins_crossed"),
        "nodes_explored": taint.get("nodes_explored"),
        "rpc_calls": taint.get("rpc_calls"),
        "stop_reason": taint.get("stop_reason"),
        "path_len": len(taint.get("path", []) or []),
        "reused_addresses": taint.get("reused_addresses"),
    }

    if not taint.get("txindex_ok") and not taint.get("reachable"):
        return 0, ("Taint A*: graf incomplet (unele prevout-uri inaccesibile, "
                   "verifica txindex=1)"), "⚪", astar_meta

    if not taint.get("reachable"):
        # Nu s-a gasit niciun capat deanonimizat in max_depth hops.
        reason = taint.get("stop_reason")
        if reason == "max_nodes":
            detail = ("Taint A*: niciun capat deanonimizat gasit in limita de noduri "
                      "explorate — moneda greu de urmarit in raza analizata")
        else:
            detail = (f"Taint A*: niciun capat deanonimizat (coinbase/adresa reutilizata) "
                      f"in {ASTAR_MAX_DEPTH} hops — drum de deanonimizare inexistent in raza analizata")
        return 8, detail, "🟢", astar_meta

    # reachable: avem un drum spre un capat deanonimizat.
    cost = taint.get("path_cost") or 0
    hops = taint.get("hops") or 0
    cjs = taint.get("coinjoins_crossed") or 0
    goal = taint.get("goal_type")

    goal_label = {
        "coinbase": "origine coinbase",
        "address_reuse": "adresa reutilizata",
    }.get(goal, goal)

    
    if cost <= 3:
        pts = -8
        detail = (f"Taint A*: drum FOARTE ieftin spre {goal_label} "
                  f"(cost={cost} biti, {hops} hops, {cjs} CoinJoin-uri traversate) "
                  f"— moneda direct trasabila, privacy critica")
        icon = "🔴"
    elif cost <= 6:
        pts = -5
        detail = (f"Taint A*: drum ieftin spre {goal_label} "
                  f"(cost={cost} biti, {hops} hops, {cjs} CoinJoin-uri) "
                  f"— trasabilitate ridicata")
        icon = "🟠"
    elif cost <= 12:
        pts = -2
        detail = (f"Taint A*: drum cu cost moderat spre {goal_label} "
                  f"(cost={cost} biti, {hops} hops, {cjs} CoinJoin-uri) "
                  f"— trasabilitate partiala, mixing-ul a ridicat costul")
        icon = "🟡"
    else:
        pts = 4
        detail = (f"Taint A*: drum scump spre {goal_label} "
                  f"(cost={cost} biti, {hops} hops, {cjs} CoinJoin-uri traversate) "
                  f"— mixing-ul a diluat semnificativ taint-ul")
        icon = "🟢"

    return pts, detail, icon, astar_meta


# ─────────────────────────────────────────────────────────────
# Scoring Engine Dash
# ─────────────────────────────────────────────────────────────

def calculate_score(tx, taint_result=None):
    """
    Scor unic de confidentialitate Dash 0-100.

    Model: pornim de la 100 (privacy ideal) si SCADEM penalizari pentru fiecare
    semnal de deanonimizare documentat in literatura. Dash este transparent
    by default, deci penalizarile de baza (lipsa CoinJoin, transparenta) sunt
    moderate, iar semnalele puternice de clustering (refolosire adrese,
    consolidare multi-input, change detectabil, taint ieftin) scad mult scorul.

    Se afiseaza DOAR factorii care penalizeaza (points < 0) plus factorul
    informativ de CoinJoin cand exista. Factorii care nu schimba scorul (+0)
    NU sunt afisati, ca sa nu apara randuri gri inutile.

    Fiecare factor penalizat are un "source_key" -> BIBLIOGRAPHY.
    """
    breakdown = []
    warnings = []

    real_vout = clean_vout(tx)
    prevout = get_prevout_info(tx)
    warnings.extend(prevout["warnings"])

    output_addresses = get_vout_addresses(real_vout)
    input_addresses = prevout["input_addresses"]

    cj = analyze_coinjoin(tx, real_vout, prevout)
    change = detect_change_output(tx, real_vout, cj)
    reuse = detect_address_reuse(input_addresses, output_addresses)
    fee_sat = estimate_fee_sat(tx, real_vout, prevout)

    vin = tx.get("vin", []) or []
    tx_type = int(tx.get("type", 0) or 0)
    size = int(tx.get("size", 0) or 0)

    if is_coinbase_tx(tx):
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
            "fee_sat": None,
            "is_coinjoin": False,
            "coinjoin_rounds": 0,
            "coinjoin_anonymity_set": 0,
            "coinjoin_denomination_duff": None,
            "warnings": ["coinbase transaction"],
            "bibliography": BIBLIOGRAPHY,
        }

    # Pornim de la privacy ideal si scadem penalizari.
    score = 100

    # ── Tranzactie speciala Dash (type != 0) ─────────────────
    if tx_type != 0:
        pts = -40
        score += pts
        breakdown.append({
            "factor": "Tip tranzactie speciala",
            "detail": f"{TX_TYPES.get(tx_type, 'Necunoscut')} — metadate de protocol, nu tranzactie orientata spre privacy",
            "points": pts,
            "source_key": None,
            "icon": "🟠",
        })

    if cj["is_coinjoin"]:
        denom_dash = (cj["denomination_duff"] or 0) / DUFF_PER_DASH
        anon = cj["anonymity_set"]
        # CoinJoin reduce penalizarea transparentei: bonus pozitiv mic, plafonat.
        bonus = min(8, 2 + anon // 2)
        score += bonus
        detail = (
            f"CoinJoin/PrivateSend detectat — denominatie {denom_dash:.8f} DASH, "
            f"anonymity set ~{anon}. Mixing-ul diluează taint-ul, dar nu îl rupe "
            f"(barieră finită, nu criptografică)."
        )
        if cj.get("weak_coinjoin"):
            detail += " (detectie partiala: valorile inputurilor nu sunt complet disponibile)"
        breakdown.append({
            "factor": "CoinJoin / PrivateSend",
            "detail": detail,
            "points": bonus,
            "source_key": "maxwell2013",
            "icon": "🟢",
        })
    else:
      
        pts = -35
        score += pts
        breakdown.append({
            "factor": "Transparenta (fara CoinJoin)",
            "detail": "Tranzactie transparenta standard — adrese si sume complet publice, fara mixing; confidentialitate efectiv nula",
            "points": pts,
            "source_key": "meiklejohn2013",
            "icon": "🔴",
        })

    # ── Refolosire adrese: common-input-ownership / clustering ──
    if reuse["has_reuse"]:
        pts = -22
        score += pts
        breakdown.append({
            "factor": "Refolosire adrese (input=output)",
            "detail": "Aceeasi adresa apare in input si output — common-input-ownership, linkability maxima",
            "points": pts,
            "source_key": "meiklejohn2013",
            "icon": "🔴",
        })

    # ── Consolidare multi-input: common-input-ownership ──────
    if not cj["is_coinjoin"]:
        n_in = len(vin)
        if n_in >= 10:
            pts = -16
            detail = f"{n_in} inputuri fara CoinJoin — consolidare puternica, toate sursele legate prin common-input-ownership"
            icon = "🔴"
        elif n_in >= 5:
            pts = -10
            detail = f"{n_in} inputuri fara CoinJoin — consolidare vizibila, surse legate"
            icon = "🟠"
        elif n_in >= 3:
            pts = -5
            detail = f"{n_in} inputuri fara CoinJoin — leaga mai multe surse"
            icon = "🟡"
        elif n_in == 2:
            pts = -2
            detail = "2 inputuri fara CoinJoin — linkability usoara prin common-input-ownership"
            icon = "🟡"
        else:
            pts = 0  # 1 input: fara consolidare, nu penalizam
            detail = None

        if pts < 0:
            score += pts
            breakdown.append({
                "factor": "Consolidare multi-input",
                "detail": detail,
                "points": pts,
                "source_key": "androulaki2013",
                "icon": icon,
            })

    # ── Change output: change-address heuristic ──────────────
    if change["has_change"]:
        pts = -10 if not cj["is_coinjoin"] else -14
        score += pts
        breakdown.append({
            "factor": "Change output",
            "detail": f"Change detectabil prin change-address heuristic: {change['reason']}",
            "points": pts,
            "source_key": "meiklejohn2013",
            "icon": "🔴",
        })

    # ── Fee fingerprint (semnal slab) ────────────────────────
    if fee_sat is not None and size > 0:
        fee_rate = fee_sat / max(1, size)
        if fee_sat <= 0:
            pts = -4
            detail = f"Fee invalid/neobisnuit: {fee_sat} duff"
            icon = "🔴"
        elif fee_rate > 100:
            pts = -5
            detail = f"Fee foarte neobisnuit: {fee_sat} duff ({fee_rate:.2f} duff/byte) — fingerprint posibil"
            icon = "🔴"
        else:
            pts = 0
            detail = None
        if pts < 0:
            score += pts
            breakdown.append({
                "factor": "Fee fingerprint",
                "detail": detail,
                "points": pts,
                "source_key": "meiklejohn2013",
                "icon": icon,
            })

    # ── Taint Tracing (A*) ───────────────────────────────────
    # Factor calculat separat prin astar_taint_trace(). Afisam doar daca
    # penalizeaza (drum de deanonimizare ieftin gasit) sau e informativ relevant.
    if taint_result:
        t_pts, t_detail, t_icon, t_meta = score_taint(taint_result)
        score += t_pts
        # Afisam factorul taint daca penalizeaza, SAU daca e pozitiv relevant
        # (drum scump / inexistent = semnal de privacy bun, merita aratat).
        if t_pts != 0:
            breakdown.append({
                "factor": "Taint tracing (A*)",
                "detail": t_detail,
                "points": t_pts,
                "source_key": "moser2013",
                "icon": t_icon,
                "astar_meta": t_meta,
            })

    score = clamp(score, 0, 100)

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
        "fee_sat": fee_sat,
        "is_coinjoin": cj["is_coinjoin"],
        "coinjoin_rounds": cj["estimated_rounds"],
        "coinjoin_anonymity_set": cj["anonymity_set"],
        "coinjoin_denomination_duff": cj["denomination_duff"],
        "warnings": warnings,
        "bibliography": BIBLIOGRAPHY,
    }


def extract_tx_info(tx):
    real_vout = clean_vout(tx)
    prevout = get_prevout_info(tx)
    cj = analyze_coinjoin(tx, real_vout, prevout)
    change = detect_change_output(tx, real_vout, cj)

    in_addresses = prevout["input_addresses"]
    out_addresses = get_vout_addresses(real_vout)
    reuse = detect_address_reuse(in_addresses, out_addresses)

    total_out_sat = sum(get_value_duff(v) for v in real_vout)
    total_in_sat = prevout["total_in_sat"] if prevout["total_in_sat"] > 0 else None
    fee_sat = estimate_fee_sat(tx, real_vout, prevout)

    return {
        "txid": tx.get("txid"),
        "block_height": tx.get("height"),
        "block_hash": tx.get("blockhash"),
        "time": tx.get("time"),
        "version": tx.get("version"),
        "type": tx.get("type", 0),
        "type_name": TX_TYPES.get(tx.get("type", 0), "Necunoscut"),
        "size_bytes": tx.get("size"),

        "vin_count": len(tx.get("vin", []) or []),
        "vout_count": len(real_vout),
        "total_out_sat": total_out_sat,
        "total_in_sat": total_in_sat,
        "fee_sat": fee_sat,

        "in_addresses": in_addresses,
        "out_addresses": out_addresses,
        "reused_addresses": reuse["reused_addresses"],

        "is_coinjoin": cj["is_coinjoin"],
        "coinjoin_rounds": cj["estimated_rounds"],
        "coinjoin_anonymity_set": cj["anonymity_set"],
        "coinjoin_denomination_duff": cj["denomination_duff"],
        "coinjoin_matching_outputs": cj["matching_outputs"],
        "coinjoin_matching_inputs": cj["matching_inputs"],

        "instantlock": tx.get("instantlock", False),
        "chainlock": tx.get("chainlock", False),
        "has_change": change["has_change"],
        "change_values": change["change_values"],
        "address_reuse": reuse["has_reuse"],
        "prevout_lookup_complete": prevout["complete"],
        "address_lookup_warnings": prevout["warnings"],

        # Dash este transparent by default.
        "sender_visible": True,
        "amount_visible": True,
        "receiver_visible": True,
    }


# ════════════════════════════════════════════════════════════
# Endpoints
# ════════════════════════════════════════════════════════════

@app.route("/api/txids")
def get_all_txids():
    con = get_db()
    rows = con.execute("SELECT txid, block_height FROM transactions ORDER BY block_height").fetchall()
    con.close()

    return jsonify({
        "count": len(rows),
        "transactions": [
            {"txid": r["txid"], "block_height": r["block_height"]}
            for r in rows
        ],
    })


@app.route("/api/score/dash/<txid>")
def get_score(txid):
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return jsonify({"error": "txid invalid"}), 400

    con = get_db()
    row = con.execute("SELECT txid FROM transactions WHERE txid = ?", (txid,)).fetchone()
    con.close()
    in_db = row is not None

    raw, err = dash_cli("getrawtransaction", txid, "1")
    if err or not raw:
        return jsonify({"error": f"Tranzactia nu a fost gasita: {err}"}), 404

    try:
        tx = json.loads(raw)
    except json.JSONDecodeError:
        return jsonify({"error": "Raspuns invalid de la nod"}), 500

    if is_coinbase_tx(tx):
        return jsonify({"error": "Aceasta e o tranzactie coinbase, nu are scor de privacy"}), 400

    
    taint_result = None
    try:
        taint_result = astar_taint_trace(txid, tx)
    except Exception:
        taint_result = None

    # A* pe graf are sens doar daca tranzactia are inputuri urmaribile
    # (vin cu txid) si nu e o tranzactie speciala fara fonduri (type != 0).
    vin = tx.get("vin", []) or []
    has_traceable_inputs = any(
        ("coinbase" not in v) and v.get("txid")
        for v in vin
    )
    astar_available = (
        int(tx.get("type", 0) or 0) == 0
        and has_traceable_inputs
        and not is_coinbase_tx(tx)
    )

    return jsonify({
        "in_demo_db": in_db,
        "tx_info": extract_tx_info(tx),
        "privacy": calculate_score(tx, taint_result),
        "taint_trace": taint_result,
        "astar_available": astar_available,
    })


@app.route("/api/astar/dash/<txid>")
def get_astar(txid):
    """
    Returneaza DOAR rezultatul A* taint tracing ca JSON
    (folosit si de pagina /graph/dash).
    """
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return jsonify({"error": "txid invalid"}), 400

    raw, err = dash_cli("getrawtransaction", txid, "1")
    if err or not raw:
        return jsonify({"error": f"Tranzactia nu a fost gasita: {err}"}), 404

    try:
        tx = json.loads(raw)
    except json.JSONDecodeError:
        return jsonify({"error": "Raspuns invalid de la nod"}), 500

    if is_coinbase_tx(tx):
        return jsonify({"error": "Tranzactie coinbase — fara taint tracing"}), 400

    if int(tx.get("type", 0) or 0) != 0:
        return jsonify({
            "error": "special_tx",
            "type": tx.get("type", 0),
            "type_name": TX_TYPES.get(tx.get("type", 0), "Necunoscut"),
        }), 200

    vin = tx.get("vin", []) or []
    has_traceable = any(("coinbase" not in v) and v.get("txid") for v in vin)
    if not has_traceable:
        return jsonify({"error": "no_inputs"}), 200

    try:
        taint = astar_taint_trace(txid, tx)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    # Imbogatim drumul cu informatii per-nod pentru vizualizare.
    enriched_path = []
    for i, node_txid in enumerate(taint.get("path", []) or []):
        if node_txid == "coinbase":
            enriched_path.append({
                "txid": "coinbase",
                "short": "⛏ COINBASE",
                "is_start": False,
                "is_goal": True,
                "is_coinbase": True,
                "depth": i,
            })
            continue

        node_info = {
            "txid": node_txid,
            "short": (node_txid[:8] + "…" + node_txid[-8:]) if len(node_txid) > 16 else node_txid,
            "is_start": i == 0,
            "is_goal": i == len(taint["path"]) - 1,
            "is_coinbase": False,
            "depth": i,
        }
        # Detalii live despre fiecare nod (CoinJoin? cate inputuri/outputuri?)
        nraw, _ = dash_cli("getrawtransaction", node_txid, "1")
        if nraw:
            try:
                ntx = json.loads(nraw)
                rv = clean_vout(ntx)
                cj = analyze_coinjoin(ntx, rv, {"total_in_sat": 0})
                node_info.update({
                    "vin_count": len(ntx.get("vin", []) or []),
                    "vout_count": len(rv),
                    "is_coinjoin": cj.get("is_coinjoin", False),
                    "anonymity_set": cj.get("anonymity_set", 0),
                    "height": ntx.get("height"),
                })
            except Exception:
                pass
        enriched_path.append(node_info)

    taint["enriched_path"] = enriched_path
    return jsonify(taint)


@app.route("/graph/dash/<txid>")
def graph_page(txid):
    """
    Pagina HTML standalone pentru traseul A* taint tracing
    (se deschide in tab nou de browser). Acelasi design ca Monero/Zcash.
    """
    if len(txid) != 64 or not all(c in "0123456789abcdefABCDEF" for c in txid):
        return Response("<h1>txid invalid</h1>", mimetype="text/html"), 400
    safe_txid = html_lib.escape(txid)
    return Response(GRAPH_HTML.replace("__TXID__", safe_txid), mimetype="text/html")


@app.route("/api/random")
def random_tx():
    """
    Alege un txid non-coinbase aleatoriu din TOT blockchain-ul testnet sincronizat.
    Range: block 0 -> ultimul block.
    Nu are limita de incercari.
    """
    result, err = dash_cli("getblockcount")
    if not result:
        return jsonify({"error": f"Nu pot citi blockcount: {err}"}), 503

    max_block = int(result)
    attempts = 0

    while True:
        attempts += 1
        height = rnd.randint(0, max_block)

        bhash, _ = dash_cli("getblockhash", str(height))
        if not bhash:
            continue

        block_raw, _ = dash_cli("getblock", bhash.strip(), "1")
        if not block_raw:
            continue

        try:
            block = json.loads(block_raw)
        except json.JSONDecodeError:
            continue

        txids = block.get("tx", [])

        # txids[0] este coinbase.
        non_cb = txids[1:] if len(txids) > 1 else []
        if not non_cb:
            continue

        txid = rnd.choice(non_cb)

        tx_raw, _ = dash_cli("getrawtransaction", txid, "1")
        if not tx_raw:
            continue

        try:
            tx = json.loads(tx_raw)
        except json.JSONDecodeError:
            continue

        if is_coinbase_tx(tx):
            continue

        return jsonify({
            "txid": txid,
            "block_height": height,
            "attempts": attempts,
            "range": {"start": 0, "end": max_block},
            "type": tx.get("type", 0),
            "type_name": TX_TYPES.get(tx.get("type", 0), "Necunoscut"),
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

    result, err = dash_cli("getblockcount")
    node_ok = result is not None

    return jsonify({
        "db": {"ok": db_ok, "tx_count": count},
        "node": {"ok": node_ok, "blockcount": result if node_ok else None, "error": err},
        "status": "ok" if db_ok and node_ok else "degraded",
    })


# ── Pagina HTML standalone pentru traseul A* taint tracing Dash ──
GRAPH_HTML = r"""<!DOCTYPE html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Traseu A* — Privacy-O-Meter Dash</title>
<style>
  :root {
    --blue: #1C75BC;
    --bg: #faf9f7;
    --card: #ffffff;
    --border: #e7e3dd;
    --text: #1a1a18;
    --text2: #5f5e5a;
    --text3: #908d87;
    --green: #1D9E75; --green-bg:#E1F5EE; --green-tx:#085041;
    --yellow:#EF9F27; --yellow-bg:#FAEEDA; --yellow-tx:#633806;
    --orange:#D85A30; --orange-bg:#FAECE7; --orange-tx:#4A1B0C;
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
  .kicker { font-size: 11px; letter-spacing: .1em; text-transform: uppercase; color: var(--blue); font-weight: 600; }
  h1 { font-size: 24px; margin: 6px 0 4px; font-family: Georgia, serif; }
  .txid { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12px; color: var(--text3); word-break: break-all; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
  .card h2 { font-size: 12px; letter-spacing: .08em; text-transform: uppercase; color: var(--text3); margin: 0 0 16px; font-weight: 600; }
  .intro { font-size: 13px; color: var(--text2); margin-bottom: 18px; }
  .svg-scroll { width: 100%; overflow-x: auto; overflow-y: hidden; -webkit-overflow-scrolling: touch; border-radius: 10px; }
  .svg-scroll svg { display: block; height: auto; }
  .svg-scroll .ehit { cursor: help; }
  .scroll-hint { font-size: 11px; color: var(--text3); margin: 6px 0 0; }
  .legend { display: flex; gap: 18px; flex-wrap: wrap; margin-top: 14px; font-size: 12px; color: var(--text2); }
  .legend span { display: inline-flex; align-items: center; gap: 6px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: var(--text3); font-weight: 600; }
  td.mono { font-family: ui-monospace, Menlo, monospace; font-size: 12px; }
  .pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 500; }
  .verdict { padding: 14px 16px; border-radius: 12px; font-size: 13px; line-height: 1.55; }
  .disclaimer { margin-top: 18px; font-size: 11.5px; font-style: italic; color: var(--text3); border-top: 1px solid var(--border); padding-top: 14px; line-height: 1.6; }
  .loading, .errbox { padding: 50px 20px; text-align: center; color: var(--text2); }
  .errbox { color: var(--red-tx); background: var(--red-bg); border-radius: 12px; }
  .infobox { color: var(--text2); background: #f3f1ec; border-radius: 12px; padding: 30px 20px; text-align:center; }
  .spin { width: 26px; height: 26px; border: 3px solid var(--border); border-top-color: var(--blue); border-radius: 50%; animation: r 0.8s linear infinite; margin: 0 auto 14px; }
  @keyframes r { to { transform: rotate(360deg); } }
  .btn { display:inline-block; margin-top:8px; font-size:12px; color:var(--blue); text-decoration:none; border:1px solid var(--blue); padding:6px 12px; border-radius:8px; cursor:pointer; background:none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="kicker">Privacy-O-Meter · Dash</div>
    <h1>Traseu A* de trasabilitate (taint tracing)</h1>
    <div class="txid">tx __TXID__</div>
  </header>
  <div id="root">
    <div class="loading"><div class="spin"></div>Se calculează traseul A*… (poate dura câteva secunde, se fac apeluri RPC live prin dash-cli)</div>
  </div>
</div>

<script>
const TXID = "__TXID__";
const API = ""; // aceeasi origine ca serverul Flask (port 5003)

function esc(s){ return String(s==null?"":s).replace(/[&<>"]/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[c])); }
function fmt(n){ return n==null ? "?" : Number(n).toLocaleString("ro-RO"); }

// Culoarea unui drum in functie de cost (in biti): ieftin = trasabil = rosu; scump = privat = verde.
function costClass(cost, reachable) {
  if (!reachable) return { dot: "var(--green)", bg: "var(--green-bg)", tx: "var(--green-tx)", bd: "var(--green)" };
  if (cost <= 3)  return { dot: "var(--red)", bg: "var(--red-bg)", tx: "var(--red-tx)", bd: "var(--red)" };
  if (cost <= 6)  return { dot: "var(--orange)", bg: "var(--orange-bg)", tx: "var(--orange-tx)", bd: "var(--orange)" };
  if (cost <= 12) return { dot: "var(--yellow)", bg: "var(--yellow-bg)", tx: "var(--yellow-tx)", bd: "var(--yellow)" };
  return { dot: "var(--green)", bg: "var(--green-bg)", tx: "var(--green-tx)", bd: "var(--green)" };
}

function buildSVG(path, reachable, cost) {
  // Layout: lant vertical de noduri (taint tracing e un drum, nu un arbore).
  const nodeW = 300, nodeH = 76, rowGap = 54;
  const padX = 30, padY = 30;
  const W = padX*2 + nodeW;
  const H = padY*2 + path.length*nodeH + (path.length-1)*rowGap;

  const cc = costClass(cost, reachable);

  let s = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg" role="img">`;
  s += `<defs><marker id="arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L8,3 L0,6 Z" fill="var(--text3)"/></marker></defs>`;

  const xOf = () => padX;
  const yOf = i => padY + i*(nodeH+rowGap);

  // Muchii intre noduri consecutive.
  for (let i = 0; i < path.length - 1; i++) {
    const x = xOf() + nodeW/2;
    const y1 = yOf(i) + nodeH;
    const y2 = yOf(i+1) - 4;
    const n2 = path[i+1];
    // Eticheta muchiei: daca nodul urmator e CoinJoin, costul e mai mare.
    const isCJ = n2 && n2.is_coinjoin;
    const ecolor = isCJ ? "var(--green)" : "var(--text3)";
    s += `<path d="M ${x} ${y1} L ${x} ${y2}" fill="none" stroke="${ecolor}" stroke-width="2" marker-end="url(#arrow)" opacity="0.8"/>`;
    if (isCJ) {
      const my = (y1+y2)/2;
      s += `<g class="ehit"><title>Hop printr-un CoinJoin (anonymity set ${esc(String(n2.anonymity_set||"?"))}) — taint diluat, cost ridicat</title>`;
      s += `<circle cx="${x}" cy="${my}" r="7" fill="var(--green)" stroke="var(--card)" stroke-width="1.5"/>`;
      s += `<text x="${x}" y="${my+3}" font-size="9" font-weight="700" fill="#fff" text-anchor="middle">CJ</text>`;
      s += `</g>`;
    }
  }

  // Noduri.
  path.forEach((n, i) => {
    const x = xOf();
    const y = yOf(i);
    const isStart = n.is_start;
    const isGoal = n.is_goal;
    const isCoinbase = n.is_coinbase;

    const stroke = isStart ? "var(--blue)"
                 : isGoal ? cc.bd
                 : isCoinbase ? "#9b9893"
                 : "var(--border)";
    const fill = isGoal ? cc.bg : "var(--card)";
    const highlight = isStart || isGoal;

    s += `<rect x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="12" fill="${fill}" stroke="${stroke}" stroke-width="${highlight?2:1}"${isCoinbase?' stroke-dasharray="4 3"':''}/>`;

    const dotColor = isStart ? "var(--blue)" : isGoal ? cc.dot : (n.is_coinjoin ? "var(--green)" : "#9b9893");
    s += `<circle cx="${x+20}" cy="${y+26}" r="6" fill="${dotColor}"/>`;
    s += `<text x="${x+36}" y="${y+30}" font-size="13" font-weight="600" font-family="ui-monospace,Menlo,monospace" fill="var(--text)">${esc(n.short)}</text>`;

    let tag = isStart ? "tranzacția analizată"
            : isCoinbase ? "origine coinbase (capăt de lanț)"
            : isGoal ? "origine deanonimizată (scop A*)"
            : `hop ${i}`;
    s += `<text x="${x+36}" y="${y+48}" font-size="10.5" fill="var(--text3)">${esc(tag)}</text>`;

    if (!isCoinbase) {
      const meta = [];
      if (n.vin_count != null) meta.push(`${n.vin_count} in · ${n.vout_count} out`);
      if (n.height != null) meta.push(`bloc ${fmt(n.height)}`);
      s += `<text x="${x+20}" y="${y+66}" font-size="11" fill="var(--text2)">${esc(meta.join(" · "))}</text>`;
    }

    // Badge CoinJoin in colt dreapta sus.
    if (n.is_coinjoin) {
      s += `<rect x="${x+nodeW-92}" y="${y+14}" width="78" height="22" rx="11" fill="var(--green-bg)"/>`;
      s += `<text x="${x+nodeW-53}" y="${y+29}" font-size="10" font-weight="600" fill="var(--green-tx)" text-anchor="middle">CoinJoin ~${esc(String(n.anonymity_set||"?"))}</text>`;
    }
  });

  s += `</svg>`;
  return s;
}

function render(d) {
  const root = document.getElementById("root");
  const path = d.enriched_path || [];
  const reachable = d.reachable;
  const cost = d.path_cost;
  const cc = costClass(cost, reachable);

  let h = "";

  // ── Diagrama SVG ──
  h += `<div class="card">`;
  h += `<h2>Drumul A* de deanonimizare</h2>`;
  h += `<div class="intro">Pornind de la tranzacția analizată, A* caută cel mai <b>ieftin</b> drum înapoi prin graful de tranzacții (prin prevout-uri) până la o <b>origine deanonimizată</b>: o tranzacție coinbase sau o adresă reutilizată. Fiecare hop transparent costă 1 bit de "rezistență"; un hop printr-un <b>CoinJoin/PrivateSend</b> costă 1 + log2(anonymity_set), fiindcă diluează taint-ul logaritmic. Drum ieftin = monedă ușor de trasat. <span style="color:var(--text3)">Notă: pe testnet, unde PrivateSend e rar, majoritatea drumurilor sunt pur transparente, deci costul iese un număr întreg (1.00, 2.00, …) egal cu numărul de hops; valorile fracționare (ex. 3.32) apar doar când drumul chiar traversează un CoinJoin.</span> Estimare euristică, nu o identificare a fluxului real de fonduri.</div>`;
  h += `<div class="svg-scroll">` + buildSVG(path, reachable, cost) + `</div>`;
  h += `<div class="legend">
    <span><i class="dot" style="background:var(--blue)"></i> tranzacția analizată (start)</span>
    <span><i class="dot" style="background:var(--green)"></i> hop prin CoinJoin (taint diluat)</span>
    <span><i class="dot" style="background:#9b9893"></i> coinbase / origine (capăt de lanț)</span>
  </div>`;
  h += `</div>`;

  // ── Card cost A* ──
  const costColor = !reachable ? "var(--green-tx)" : cc.tx;
  const costBg = !reachable ? "var(--green-bg)" : cc.bg;
  const costVal = reachable ? Number(cost).toFixed(2) : "∞";
  h += `<div class="card"><h2>Cost A* — rezistența la deanonimizare</h2>`;
  h += `<div style="display:flex;gap:20px;flex-wrap:wrap;align-items:center">`;
  h += `<div style="font-size:30px;font-weight:700;color:${costColor};background:${costBg};padding:8px 18px;border-radius:14px">${costVal} <span style="font-size:14px;font-weight:500">biți</span></div>`;
  h += `<div style="font-size:13px;color:var(--text2);line-height:1.55;flex:1;min-width:220px">Costul total g(scop) al celui mai ieftin drum găsit spre o origine deanonimizată, în biți de incertitudine, de-a lungul a ${esc(String(reachable ? d.hops : d.nodes_explored))} ${reachable ? "hops" : "noduri explorate"}. Fiecare hop transparent costă 1; un CoinJoin costă 1 + log2(anonymity_set). A* a traversat <b>${esc(String(d.coinjoins_crossed||0))} CoinJoin-uri</b> pe acest drum${(d.coinjoins_crossed>0)?", care au ridicat costul logaritmic":""}. Cu cât costul e mai mare, cu atât moneda e mai greu de urmărit.</div>`;
  h += `</div></div>`;

  // ── Verdict ──
  let vmsg;
  if (!reachable) {
    vmsg = `A* a explorat graful până la adâncimea maximă (${esc(String(d.stop_reason === "max_nodes" ? "limita de noduri" : "max_depth"))}) <b>fără să atingă o origine deanonimizată</b>. Niciun drum suficient de ieftin spre o sursă identificabilă (coinbase sau adresă reutilizată) nu există în această limită — un adversar s-ar lovi de prea multă incertitudine. Acesta este cel mai bun rezultat de confidențialitate posibil pentru Dash transparent.`;
  } else if (cost <= 3) {
    vmsg = `Drum FOARTE ieftin (${esc(Number(cost).toFixed(2))} biți) spre o origine deanonimizată, în doar ${esc(String(d.hops))} hops, fără niciun CoinJoin care să rupă lanțul. Moneda este direct trasabilă — un adversar ar urmări proveniența cu incertitudine minimă. Confidențialitate critică.`;
  } else if (cost <= 6) {
    vmsg = `Drum relativ ieftin (${esc(Number(cost).toFixed(2))} biți) spre o origine deanonimizată. Trasabilitate ridicată — chiar dacă există ceva structură pe drum, un adversar ar parcurge lanțul cu efort moderat.`;
  } else if (cost <= 12) {
    vmsg = `Drum cu cost moderat (${esc(Number(cost).toFixed(2))} biți). Cele ${esc(String(d.coinjoins_crossed||0))} CoinJoin-uri traversate au ridicat prețul deanonimizării, dar drumul rămâne accesibil unui adversar determinat. Trasabilitate parțială.`;
  } else {
    vmsg = `Chiar dacă există un drum, este SCUMP (${esc(Number(cost).toFixed(2))} biți). Cele ${esc(String(d.coinjoins_crossed||0))} CoinJoin-uri traversate au diluat semnificativ taint-ul — un adversar ar trebui să învingă o incertitudine mare la fiecare mix. Confidențialitate practică bună.`;
  }
  h += `<div class="card"><h2>Concluzia analizei</h2><div class="verdict" style="background:${!reachable?'var(--green-bg)':cc.bg};color:${!reachable?'var(--green-tx)':cc.tx};border-left:3px solid ${!reachable?'var(--green)':cc.bd}">${vmsg}</div></div>`;

  // ── Tabel noduri ──
  if (path.length) {
    h += `<div class="card"><h2>Detalii noduri pe traseu</h2><table><thead><tr>
      <th>#</th><th>Tranzacție</th><th>Rol</th><th>Inputs</th><th>Outputs</th><th>CoinJoin</th><th>Bloc</th>
    </tr></thead><tbody>`;
    path.forEach((n, i) => {
      const role = n.is_start ? "start"
                 : n.is_coinbase ? "scop·coinbase"
                 : n.is_goal ? "scop"
                 : "hop "+i;
      const cjTxt = n.is_coinbase ? "—"
                  : n.is_coinjoin
                    ? `<span class="pill" style="background:var(--green-bg);color:var(--green-tx)">DA (~${esc(String(n.anonymity_set||"?"))})</span>`
                    : `<span class="pill" style="background:var(--color-background-secondary,#f3f1ec);color:var(--text2)">nu</span>`;
      h += `<tr>
        <td>${i}<div style="font-size:10px;color:var(--text3)">${esc(role)}</div></td>
        <td class="mono">${esc(n.short)}</td>
        <td style="font-size:11px">${esc(role)}</td>
        <td>${n.vin_count != null ? n.vin_count : "—"}</td>
        <td>${n.vout_count != null ? n.vout_count : "—"}</td>
        <td>${cjTxt}</td>
        <td>${n.height != null ? fmt(n.height) : "—"}</td>
      </tr>`;
    });
    h += `</tbody></table>
      <div style="font-size:11px;color:var(--text3);margin-top:8px">Fiecare CoinJoin pe traseu adaugă anonymity_set la costul total g — de aceea drumurile care trec prin mix-uri sunt mai "scumpe" de urmărit.</div>
    </div>`;
  }

  // ── Metrici A* ──
  h += `<div class="card"><h2>Metrici căutare A*</h2><table><tbody>
    <tr><td>Drum găsit spre origine</td><td><b>${reachable ? "DA" : "NU"}</b></td></tr>
    <tr><td>Tip origine atinsă</td><td>${esc(d.goal_type || "—")}</td></tr>
    <tr><td>Cost total g(scop)</td><td>${reachable ? esc(String(cost)) : "∞"}</td></tr>
    <tr><td>Hops până la scop</td><td>${reachable ? esc(String(d.hops)) : "—"}</td></tr>
    <tr><td>CoinJoin-uri traversate</td><td>${esc(String(d.coinjoins_crossed || 0))}</td></tr>
    <tr><td>Noduri explorate</td><td>${esc(String(d.nodes_explored || 0))}</td></tr>
    <tr><td>Apeluri RPC (dash-cli)</td><td>${esc(String(d.rpc_calls || 0))}</td></tr>
    <tr><td>Motiv oprire</td><td>${esc(d.stop_reason || "—")}</td></tr>
  </tbody></table></div>`;

  // ── Disclaimer ──
  h += `<div class="card"><div class="disclaimer">Această analiză este o estimare euristică de tip taint tracing, folosită în blockchain forensics. Drumul găsit de A* reprezintă cea mai probabilă cale de deanonimizare pe baza grafului public de tranzacții, NU o dovadă a fluxului real de fonduri. Un nod marcat ca origine poate fi, în realitate, doar un punct unde informația observabilă se termină.</div></div>`;

  root.innerHTML = h;
}

fetch(`${API}/api/astar/dash/${TXID}`)
  .then(r => r.json().then(d => ({ ok: r.ok, d })))
  .then(({ ok, d }) => {
    const root = document.getElementById("root");
    if (!ok && !d.error) {
      root.innerHTML = `<div class="errbox">Nu am putut calcula traseul A*.</div>`;
      return;
    }
    // Tranzactie speciala Dash (type != 0)
    if (d.error === "special_tx") {
      root.innerHTML = `<div class="infobox">Aceasta este o <b>tranzacție specială Dash</b> (${esc(d.type_name || "tip " + d.type)}), nu o tranzacție de utilizator.<br><br>Nu are inputuri de fonduri de urmărit, deci taint tracing-ul A* nu se aplică. Încearcă un txid de tip standard (type 0) cu inputuri și outputuri reale.</div>`;
      return;
    }
    if (d.error === "no_inputs") {
      root.innerHTML = `<div class="infobox">Această tranzacție nu are inputuri urmăribile (vin gol sau fără referințe prevout), deci A* nu poate construi un traseu.</div>`;
      return;
    }
    if (d.error) {
      root.innerHTML = `<div class="errbox">Nu am putut calcula traseul A*:<br>${esc(d.error)}</div>`;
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
    print("Privacy-O-Meter Dash API pornit pe http://localhost:5003")
    print(f"   DB:  {DB_PATH}")
    print(f"   CLI: {DASH_CLI} {NETWORK}")
    app.run(debug=True, host="0.0.0.0", port=5003)
