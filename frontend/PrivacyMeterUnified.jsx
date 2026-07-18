import { useState, useEffect, useRef } from "react";

const COINS = {
  monero: {
    name: "Monero",
    network: "Stagenet",
    api: "http://localhost:5002",
    endpoint: "monero",
    color: "#F26822",
    bg: "#FEF0E7",
    text: "#7A2E00",
    tags: ["Ring Signatures", "Stealth Addresses", "RingCT"],
    tagBg: "#FEF0E7", tagColor: "#7A2E00",
  },
  dash: {
    name: "Dash",
    network: "Testnet",
    api: "http://localhost:5003",
    endpoint: "dash",
    color: "#1C75BC",
    bg: "#E6F1FB",
    text: "#0C3460",
    tags: ["PrivateSend / CoinJoin", "X11 Algorithm", "InstantSend"],
    tagBg: "#E6F1FB", tagColor: "#0C3460",
  },
  zcash: {
    name: "Zcash",
    network: "Testnet",
    api: "http://localhost:5004",
    endpoint: "zcash",
    color: "#ECB244",
    bg: "#FFF6E0",
    text: "#684600",
    tags: ["Shielded Addresses", "Sapling / Orchard", "zk-SNARKs"],
    tagBg: "#FFF6E0", tagColor: "#684600",
  },
};

const SCORE_LEVELS = [
  { min: 70, label: "BUN",    color: "#1D9E75", bg: "#E1F5EE", text: "#085041" },
  { min: 40, label: "MEDIU",  color: "#EF9F27", bg: "#FAEEDA", text: "#633806" },
  { min: 20, label: "SCAZUT", color: "#D85A30", bg: "#FAECE7", text: "#4A1B0C" },
  { min: 0,  label: "CRITIC", color: "#E24B4A", bg: "#FCEBEB", text: "#501313" },
];

function getLevel(score) {
  return SCORE_LEVELS.find(l => score >= l.min) || SCORE_LEVELS[3];
}

function formatDashDenom(duff) {
  if (!duff && duff !== 0) return "—";
  return `${(duff / 100000000).toFixed(8)} DASH`;
}

function formatZat(zat) {
  if (!zat && zat !== 0) return "—";
  return `${zat} zat`;
}

function AnimatedMeter({ score, color }) {
  const [displayed, setDisplayed] = useState(0);
  const rafRef = useRef(null);

  useEffect(() => {
    setDisplayed(0);
    let start = null;
    const duration = 1200;
    const animate = (ts) => {
      if (!start) start = ts;
      const p = Math.min((ts - start) / duration, 1);
      const ease = 1 - Math.pow(1 - p, 3);
      setDisplayed(Math.round(ease * score));
      if (p < 1) rafRef.current = requestAnimationFrame(animate);
    };
    rafRef.current = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(rafRef.current);
  }, [score]);

  const circ = 2 * Math.PI * 54;
  const dash_val = (displayed / 100) * circ;

  return (
    <svg width="140" height="140" viewBox="0 0 140 140">
      <circle cx="70" cy="70" r="54" fill="none" stroke="#E8E6E0" strokeWidth="10" />
      <circle cx="70" cy="70" r="54" fill="none" stroke={color} strokeWidth="10"
        strokeDasharray={`${dash_val} ${circ}`} strokeLinecap="round"
        transform="rotate(-90 70 70)" />
      <text x="70" y="66" textAnchor="middle" fontSize="30" fontWeight="500"
        fill={color} fontFamily="Georgia, serif">{displayed}</text>
      <text x="70" y="86" textAnchor="middle" fontSize="12"
        fill="#888780" fontFamily="Georgia, serif">/ 100</text>
    </svg>
  );
}


function ScoreBreakdownSummary({ privacy }) {
  if (!privacy || privacy.protocol_score === undefined || privacy.heuristic_score === undefined) {
    return null;
  }

  const rows = [
    { label: "Protocol", value: `${privacy.protocol_score}/70` },
    { label: "Heuristic", value: `${privacy.heuristic_score}/30` },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4, width: "100%", maxWidth: 150 }}>
      {rows.map(r => (
        <div key={r.label} style={{
          display: "flex",
          justifyContent: "space-between",
          gap: 8,
          fontSize: 11,
          color: "var(--color-text-secondary)",
          background: "var(--color-background-secondary)",
          borderRadius: 12,
          padding: "3px 8px",
        }}>
          <span>{r.label}</span>
          <strong style={{ color: "var(--color-text-primary)" }}>{r.value}</strong>
        </div>
      ))}
    </div>
  );
}


function FactorRow({ factor, delay, bibliography }) {
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    const t = setTimeout(() => setVisible(true), delay);
    return () => clearTimeout(t);
  }, [delay]);

  const pts = factor.points;
  const dotColor = pts > 0 ? "#1D9E75" : pts < 0 ? "#E24B4A" : "#B4B2A9";

  return (
    <div style={{
      display: "flex", alignItems: "center", justifyContent: "space-between",
      padding: "10px 0", borderBottom: "0.5px solid rgba(128,128,128,0.12)",
      opacity: visible ? 1 : 0, transform: visible ? "translateX(0)" : "translateX(-10px)",
      transition: "opacity 0.3s ease, transform 0.3s ease",
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <div style={{ width: 8, height: 8, borderRadius: "50%", background: dotColor, flexShrink: 0 }} />
        <div>
          <div style={{ fontSize: 13, fontWeight: 500, color: "var(--color-text-primary)", fontFamily: "Georgia, serif", display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            {factor.factor}
            {factor.category && (
              <span style={{
                fontSize: 9,
                textTransform: "uppercase",
                letterSpacing: "0.06em",
                color: "var(--color-text-tertiary)",
                background: "var(--color-background-secondary)",
                borderRadius: 10,
                padding: "1px 6px",
                fontFamily: "var(--font-sans)",
              }}>
                {factor.category}
              </span>
            )}
            {factor.source_key && bibliography && bibliography[factor.source_key] && (
              <span style={{
                fontSize: 9,
                letterSpacing: "0.04em",
                color: "var(--color-text-tertiary)",
                background: "var(--color-background-secondary)",
                borderRadius: 10,
                padding: "1px 7px",
                fontFamily: "var(--font-sans)",
                fontStyle: "italic",
              }}>
                {bibliography[factor.source_key].ref}
              </span>
            )}
          </div>
          <div style={{ fontSize: 12, color: "var(--color-text-secondary)", marginTop: 1 }}>
            {factor.detail}
          </div>
        </div>
      </div>
      <div style={{
        fontSize: 13, fontWeight: 500, minWidth: 36, textAlign: "right",
        color: pts > 0 ? "#085041" : pts < 0 ? "#501313" : "#5F5E5A",
        background: pts > 0 ? "#E1F5EE" : pts < 0 ? "#FCEBEB" : "var(--color-background-secondary)",
        padding: "3px 10px", borderRadius: 20,
      }}>
        {pts > 0 ? `+${pts}` : pts === 0 ? "±0" : pts}
      </div>
    </div>
  );
}

function InfoGrid({ info, coin, privacy }) {
  const zcashShieldedUnits =
    (info.shielded_output_count || 0) +
    (info.shielded_spend_count || 0) +
    (info.orchard_actions || 0) +
    (info.joinsplit_count || 0);

  const zcashFee =
    privacy?.fee_zat ??
    info.fee_zat ??
    info.orchard_value_balance_zat ??
    info.sapling_value_balance_zat;

  const moneroRing =
    info.ring_size_min && info.ring_size_max && info.ring_size_min !== info.ring_size_max
      ? `${info.ring_size_min}-${info.ring_size_max}`
      : info.ring_size;

  const fields = coin === "monero" ? [
    { label: "Ring Size",     value: moneroRing },
    { label: "RCT Type",      value: info.rct_type_name || info.rct_type },
    { label: "Bloc",          value: info.block_height !== undefined ? `#${Number(info.block_height).toLocaleString()}` : "—" },
    { label: "Marime",        value: info.size_bytes ? `${info.size_bytes} B` : "—" },
    { label: "Inputs",        value: info.inputs_count },
    { label: "Outputs",       value: info.outputs_count },
    { label: "Bulletproofs+", value: info.bulletproofs_plus > 0 ? "DA" : "NU" },
    { label: "Fee (XMR)",     value: info.fee_xmr ? info.fee_xmr.toFixed(6) : "—" },
  ] : coin === "zcash" ? [
    { label: "Tip TX",          value: info.tx_type },
    { label: "Directie",        value: info.direction || "—" },
    { label: "Bloc",            value: info.block_height !== undefined ? `#${Number(info.block_height).toLocaleString()}` : "—" },
    { label: "Marime",          value: info.size_bytes ? `${info.size_bytes} B` : "—" },
    { label: "T Inputs",        value: info.vin_count },
    { label: "T Outputs",       value: info.vout_count },
    { label: "Shielded Units",  value: zcashShieldedUnits },
    { label: "Fee / Balance",   value: formatZat(zcashFee) },
  ] : [
    { label: "Tip TX",    value: info.type_name },
    { label: "Versiune",  value: `v${info.version}` },
    { label: "Bloc",      value: info.block_height !== undefined ? `#${Number(info.block_height).toLocaleString()}` : "—" },
    { label: "Marime",    value: info.size_bytes ? `${info.size_bytes} B` : "—" },
    { label: "Inputs",    value: info.vin_count },
    { label: "Outputs",   value: info.vout_count },
    { label: "CoinJoin",  value: info.is_coinjoin ? `DA (set ~${info.coinjoin_anonymity_set || "?"})` : "NU" },
    { label: "Denom",     value: info.coinjoin_denomination_duff ? formatDashDenom(info.coinjoin_denomination_duff) : "—" },
  ];

  return (
    <div style={{
      display: "grid", gridTemplateColumns: "repeat(4, minmax(0,1fr))",
      gap: "1px", background: "var(--color-border-tertiary)",
      border: "0.5px solid var(--color-border-tertiary)",
      borderRadius: "var(--border-radius-lg)", overflow: "hidden",
    }}>
      {fields.map(f => (
        <div key={f.label} style={{ background: "var(--color-background-primary)", padding: "12px 14px" }}>
          <div style={{ fontSize: 10, color: "var(--color-text-tertiary)", marginBottom: 4, textTransform: "uppercase", letterSpacing: "0.06em" }}>
            {f.label}
          </div>
          <div style={{ fontSize: 12, fontWeight: 500, color: "var(--color-text-primary)", fontFamily: "Georgia, serif", wordBreak: "break-all" }}>
            {f.value ?? "—"}
          </div>
        </div>
      ))}
    </div>
  );
}

function MoneroBadges({ info }) {
  const hasPaymentId = !!info.payment_id_plain || !!info.payment_id_enc;
  const badges = [
    { label: "Sender ascuns",   ok: !info.sender_visible },
    { label: "Suma ascunsa",    ok: !info.amount_visible },
    { label: "Receiver ascuns", ok: !info.addresses_visible },
    { label: "RingCT activ",    ok: info.rct_type >= 3 },
    { label: "Payment ID",      bad: hasPaymentId },
  ];
  return (
    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 10 }}>
      {badges.map(b => {
        const good = b.ok === true || b.bad === false;
        return (
          <div key={b.label} style={{
            display: "flex", alignItems: "center", gap: 6,
            padding: "4px 10px", borderRadius: 20,
            background: good ? "#E1F5EE" : "#FCEBEB",
            fontSize: 12, color: good ? "#085041" : "#501313",
          }}>
            <div style={{ width: 6, height: 6, borderRadius: "50%", background: good ? "#1D9E75" : "#E24B4A" }} />
            {b.label}
          </div>
        );
      })}
    </div>
  );
}

function DashBadges({ info }) {
  const badges = [
    { label: "CoinJoin pattern", ok: info.is_coinjoin },
    { label: "Sender vizibil",   bad: info.sender_visible },
    { label: "Suma vizibila",    bad: info.amount_visible },
    { label: "Receiver vizibil", bad: info.receiver_visible },
    { label: "Address reuse",    bad: info.address_reuse },
    { label: "Change detectabil", bad: info.has_change },
  ];
  return (
    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 10 }}>
      {badges.map(b => {
        const good = b.ok === true || b.bad === false;
        return (
          <div key={b.label} style={{
            display: "flex", alignItems: "center", gap: 6,
            padding: "4px 10px", borderRadius: 20,
            background: good ? "#E1F5EE" : "#FCEBEB",
            fontSize: 12, color: good ? "#085041" : "#501313",
          }}>
            <div style={{ width: 6, height: 6, borderRadius: "50%", background: good ? "#1D9E75" : "#E24B4A" }} />
            {b.label}
          </div>
        );
      })}
    </div>
  );
}


function ZcashBadges({ info }) {
  const hasShielded =
    (info.shielded_spend_count || 0) > 0 ||
    (info.shielded_output_count || 0) > 0 ||
    (info.orchard_actions || 0) > 0 ||
    (info.joinsplit_count || 0) > 0;

  const hasTransparentIn = (info.vin_count || 0) > 0;
  const hasTransparentOut = (info.vout_count || 0) > 0;
  const shieldedOnly = hasShielded && !hasTransparentIn && !hasTransparentOut;

  const badges = [
    { label: "Shielded-only",       ok: shieldedOnly },
    { label: "Transparent inputs",  bad: hasTransparentIn },
    { label: "Transparent outputs", bad: hasTransparentOut },
    { label: "Same-tx reuse",       bad: !!info.same_tx_address_reuse },
    { label: "Orchard",             ok: !!info.uses_orchard },
  ];

  return (
    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 10 }}>
      {badges.map(b => {
        const good = b.ok === true || b.bad === false;
        return (
          <div key={b.label} style={{
            display: "flex", alignItems: "center", gap: 6,
            padding: "4px 10px", borderRadius: 20,
            background: good ? "#E1F5EE" : "#FCEBEB",
            fontSize: 12, color: good ? "#085041" : "#501313",
          }}>
            <div style={{ width: 6, height: 6, borderRadius: "50%", background: good ? "#1D9E75" : "#E24B4A" }} />
            {b.label}
          </div>
        );
      })}
    </div>
  );
}


function AddressList({ label, addresses }) {
  if (!addresses || addresses.length === 0) return null;
  return (
    <div style={{ marginTop: 10 }}>
      <div style={{ fontSize: 10, color: "var(--color-text-tertiary)", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 6 }}>
        {label}
      </div>
      {addresses.filter(Boolean).map((addr, i) => (
        <div key={i} style={{
          fontFamily: "var(--font-mono)", fontSize: 11, color: "#A32D2D",
          background: "#FCEBEB", padding: "4px 10px",
          borderRadius: "var(--border-radius-md)", marginBottom: 3, wordBreak: "break-all"
        }}>
          {addr}
        </div>
      ))}
    </div>
  );
}

function WarningsBox({ warnings }) {
  if (!warnings || warnings.length === 0) return null;
  return (
    <div style={{ marginTop: 10, fontSize: 12, color: "#633806", background: "#FAEEDA", padding: "8px 10px", borderRadius: "var(--border-radius-md)", lineHeight: 1.5 }}>
      {warnings.join(" | ")}
    </div>
  );
}

function Recommendations({ breakdown }) {
  const tips = {
    "Protocol Dash": "Pentru Dash, confidentialitatea reala vine doar din patternuri CoinJoin/PrivateSend.",
    "Anonymity set": "Cauta tranzactii cu mai multe outputuri egale pe aceeasi denominatie.",
    "Denominatii input": "CoinJoin este mai puternic cand inputurile si outputurile respecta denominatiile standard.",
    "Protocol Zcash": "Folositi tranzactii z→z Orchard pentru confidentialitate maxima in Zcash.",
    "Transparent leakage": "Evitati inputurile/outputurile transparente cand scopul este confidentialitatea.",
    "Protocol shielded": "Preferati Orchard cand este disponibil pentru tranzactii shielded moderne.",
    "Protocol legacy": "Evitati Sprout/JoinSplit pentru tranzactii noi.",
    "Refolosire adresă": "Generati adrese noi si evitati sa trimiteti change catre aceeasi adresa.",
    "Refolosire adrese": "Generati o adresa noua pentru fiecare tranzactie.",
    "Address reuse": "Evitati reutilizarea adreselor vizibile.",
    "Change output": "Un change output usor identificabil reduce privacy-ul practic.",
    "Fee": "Folositi fee-uri normale pentru a evita fingerprinting-ul.",
    "Fee / value balance": "Folositi fee-uri normale pentru a evita fingerprinting-ul.",
    "Fee fingerprint": "Fee-urile foarte neobisnuite pot identifica walletul sau comportamentul.",
    "Payment ID": "Evitati Payment ID-urile; folositi subaddresses.",
    "Payment ID plain": "Evitati Payment ID-urile plaintext — folositi subaddresses.",
    "Payment ID encrypted": "Payment ID-urile encrypted pot lega tranzactiile. Preferati subaddresses.",
    "Unlock time": "Evitati setarea unui unlock time nestandard.",
    "Input pattern": "Patternurile rare de inputuri pot deveni fingerprint.",
    "Output pattern": "Patternurile rare de outputuri pot deveni fingerprint.",
    "Extra field": "Campurile extra neobisnuite pot reduce anonimitatea practica.",
    "Marime tranzactie": "Tranzactiile foarte mari pot iesi in evidenta.",
    "Double spend flag": "Verificati tranzactia; flagul operational poate indica probleme.",
    "Tip script": "Scripturile nu ascund sumele sau adresele in Dash transparent.",
    "Tip tranzactie speciala": "Tranzactiile speciale Dash nu sunt orientate spre privacy.",
  };

  const issues = breakdown.filter(f => f.points < 0);
  if (!issues.length) return null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      {issues.map(f => (
        <div key={f.factor} style={{
          display: "flex", gap: 10, alignItems: "flex-start",
          padding: "10px 12px", background: "#FAEEDA",
          borderRadius: "var(--border-radius-md)", borderLeft: "3px solid #EF9F27",
        }}>
          <div style={{ fontSize: 14, flexShrink: 0, marginTop: 1, color: "#854F0B" }}>!</div>
          <div style={{ fontSize: 12, color: "#633806", lineHeight: 1.6 }}>
            <strong>{f.factor}:</strong> {tips[f.factor] || f.detail}
          </div>
        </div>
      ))}
    </div>
  );
}

function Bibliografie({ bibliography }) {
  if (!bibliography || Object.keys(bibliography).length === 0) return null;
  const entries = Object.values(bibliography);
  return (
    <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem" }}>
      <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 12 }}>
        Bibliografie — surse pentru factorii de scoring
      </div>
      <div style={{ fontSize: 12, color: "var(--color-text-secondary)", marginBottom: 14, lineHeight: 1.5 }}>
        Fiecare factor de mai sus este derivat dintr-o euristică sau un atac documentat în literatura de specialitate. Ponderile reflectă severitatea relativă a fiecărei slăbiciuni.
      </div>
      <ol style={{ margin: 0, paddingLeft: 20, display: "flex", flexDirection: "column", gap: 8 }}>
        {entries.map((e, i) => (
          <li key={i} style={{ fontSize: 12, color: "var(--color-text-primary)", lineHeight: 1.5 }}>
            <strong>{e.ref}</strong> — <span style={{ fontStyle: "italic" }}>{e.title}</span>
            {e.venue && <span style={{ color: "var(--color-text-tertiary)" }}> · {e.venue}</span>}
          </li>
        ))}
      </ol>
    </div>
  );
}

export default function PrivacyMeterUnified() {
  const [coin, setCoin]         = useState("monero");
  const [txid, setTxid]         = useState("");
  const [result, setResult]     = useState(null);
  const [loading, setLoading]   = useState(false);
  const [error, setError]       = useState(null);
  const [nodeInfo, setNodeInfo] = useState({});
  const [randLoad, setRandLoad] = useState(false);

  const cfg = COINS[coin];

  // Health check la schimbarea monedei
  useEffect(() => {
    setResult(null); setError(null); setTxid("");
    fetch(`${cfg.api}/api/health`)
      .then(r => r.json())
      .then(d => setNodeInfo(prev => ({ ...prev, [coin]: d })))
      .catch(() => setNodeInfo(prev => ({ ...prev, [coin]: null })));
  }, [coin]);

  const analyze = async (id) => {
    const target = (id || txid).trim();
    if (!target) return;
    if (target !== txid) setTxid(target);
    setLoading(true); setError(null); setResult(null);
    try {
      const r = await fetch(`${cfg.api}/api/score/${cfg.endpoint}/${target}`);
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "Eroare necunoscuta");
      setResult(d);
    } catch (e) { setError(e.message); }
    finally { setLoading(false); }
  };

  const randomTx = async () => {
    setRandLoad(true); setError(null);
    try {
      const r = await fetch(`${cfg.api}/api/random`);
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "Eroare random");
      await analyze(d.txid);
    } catch (e) { setError(e.message); }
    finally { setRandLoad(false); }
  };

  const info      = nodeInfo[coin];
  const nodeOk    = info?.node?.ok;
  const height    = coin === "monero" ? info?.node?.height : info?.node?.blockcount;
  const level     = result ? getLevel(result.privacy.score) : null;

  return (
    <div style={{ maxWidth: 740, margin: "0 auto", padding: "2rem 1rem", fontFamily: "var(--font-sans)" }}>

      {/* Header */}
      <div style={{ textAlign: "center", marginBottom: "1.5rem" }}>
        <div style={{ fontSize: 11, letterSpacing: "0.15em", textTransform: "uppercase", color: "var(--color-text-tertiary)", marginBottom: 6 }}>
          Privacy Coins — Analiza comparativa
        </div>
        <h1 style={{ fontSize: 28, fontWeight: 500, fontFamily: "Georgia, serif", color: "var(--color-text-primary)", margin: 0 }}>
          Privacy-O-Meter
        </h1>
        <p style={{ fontSize: 13, color: "var(--color-text-secondary)", marginTop: 6 }}>
          Analizeaza confidentialitatea tranzactiilor Monero, Dash si Zcash in timp real
        </p>
      </div>

      {/* Coin selector */}
      <div style={{ display: "flex", gap: 8, marginBottom: "1.25rem", justifyContent: "center" }}>
        {Object.entries(COINS).map(([key, c]) => {
          const ni = nodeInfo[key];
          const ok = ni?.node?.ok;
          const active = coin === key;
          return (
            <button
              key={key}
              onClick={() => setCoin(key)}
              style={{
                padding: "10px 28px", borderRadius: "var(--border-radius-lg)",
                border: active ? `2px solid ${c.color}` : "0.5px solid var(--color-border-tertiary)",
                background: active ? c.bg : "var(--color-background-primary)",
                color: active ? c.text : "var(--color-text-secondary)",
                fontWeight: active ? 500 : 400, fontSize: 14,
                cursor: "pointer", transition: "all 0.2s ease",
                display: "flex", alignItems: "center", gap: 8,
              }}
            >
              <div style={{ width: 7, height: 7, borderRadius: "50%", background: ok === undefined ? "#B4B2A9" : ok ? "#1D9E75" : "#E24B4A" }} />
              {c.name}
              <span style={{ fontSize: 10, opacity: 0.7 }}>{c.network}</span>
            </button>
          );
        })}
      </div>

      {/* Tags moneda curenta */}
      <div style={{ display: "flex", justifyContent: "center", gap: 8, marginBottom: "1rem", flexWrap: "wrap" }}>
        {cfg.tags.map(t => (
          <div key={t} style={{ fontSize: 11, padding: "3px 10px", borderRadius: 20, background: cfg.tagBg, color: cfg.tagColor }}>
            {t}
          </div>
        ))}
        <div style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--color-text-tertiary)" }}>
          <div style={{ width: 6, height: 6, borderRadius: "50%", background: nodeOk === undefined ? "#B4B2A9" : nodeOk ? "#1D9E75" : "#E24B4A" }} />
          {nodeOk === undefined ? "Verificare..." : nodeOk
            ? `Nod activ — bloc #${height ? parseInt(height).toLocaleString() : "?"}`
            : "Nod offline"}
        </div>
      </div>

      {/* Search */}
      <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem", marginBottom: "1rem" }}>
        <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
          <input
            value={txid}
            onChange={e => setTxid(e.target.value)}
            onKeyDown={e => e.key === "Enter" && analyze()}
            placeholder={`Introdu orice txid ${cfg.name} (64 hex)...`}
            style={{ flex: 1, fontFamily: "var(--font-mono)", fontSize: 12 }}
          />
          <button
            onClick={() => analyze()} disabled={loading || !txid.trim()}
            style={{ padding: "0 20px", background: cfg.color, color: "#fff", border: "none", borderRadius: "var(--border-radius-md)", cursor: "pointer", fontWeight: 500 }}
          >
            {loading ? "..." : "Analizeaza"}
          </button>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 11, color: "var(--color-text-tertiary)" }}>sau</span>
          <button onClick={randomTx} disabled={randLoad || loading} style={{ fontSize: 12, padding: "4px 14px" }}>
            {randLoad ? "Se cauta..." : "Txid aleatoriu din blockchain"}
          </button>
        </div>
      </div>

      {/* Error */}
      {error && (
        <div style={{ padding: "12px 16px", background: "#FCEBEB", borderRadius: "var(--border-radius-md)", marginBottom: "1rem", fontSize: 13, color: "#501313", borderLeft: "3px solid #E24B4A" }}>
          {error}
        </div>
      )}

      {/* Loading */}
      {(loading || randLoad) && !error && (
        <div style={{ textAlign: "center", padding: "3rem 0", color: "var(--color-text-secondary)", fontSize: 13 }}>
          <div style={{ fontSize: 24, marginBottom: 8 }}>⟳</div>
          {randLoad ? `Selectare bloc aleatoriu din ${cfg.name}...` : `Interogare nod ${cfg.name}...`}
        </div>
      )}

      {/* Result */}
      {result && !loading && (() => {
        const txInfo = result.tx_info;
        const priv   = result.privacy;
        return (
          <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>

            {/* CoinJoin banner pentru Dash */}
            {coin === "dash" && txInfo.is_coinjoin && (
              <div style={{ padding: "12px 16px", background: "#E1F5EE", borderRadius: "var(--border-radius-md)", borderLeft: `3px solid ${cfg.color}`, fontSize: 13, color: "#085041", fontWeight: 500 }}>
                ✓ CoinJoin / PrivateSend pattern detectat — set ~{txInfo.coinjoin_anonymity_set || "?"}, denom {txInfo.coinjoin_denomination_duff ? formatDashDenom(txInfo.coinjoin_denomination_duff) : "—"}
              </div>
            )}

            {/* Meter + breakdown */}
            <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.5rem", display: "grid", gridTemplateColumns: "auto 1fr", gap: "2rem", alignItems: "center" }}>
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 10 }}>
                <AnimatedMeter score={priv.score} color={level.color} />
                <div style={{ padding: "4px 16px", borderRadius: 20, background: level.bg, color: level.text, fontSize: 12, fontWeight: 500, letterSpacing: "0.08em" }}>
                  {level.label}
                </div>
                <ScoreBreakdownSummary privacy={priv} />
                <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", textAlign: "center" }}>
                  {cfg.name} {cfg.network}
                </div>
              </div>
              <div>
                <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 8 }}>
                  Breakdown factori
                </div>
                {priv.breakdown.length === 0 ? (
                  <div style={{ fontSize: 13, color: "var(--color-text-secondary)", padding: "10px 0", lineHeight: 1.5 }}>
                    Nicio penalizare detectată — tranzacția nu prezintă semnale de deanonimizare cunoscute din literatură. Scor maxim de confidențialitate.
                  </div>
                ) : (
                  priv.breakdown.map((f, i) => (
                    <FactorRow key={f.factor + i} factor={f} delay={i * 80} bibliography={priv.bibliography} />
                  ))
                )}
              </div>
            </div>

            {/* Privacy guarantees */}
            <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem" }}>
              <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 8 }}>
                {coin === "monero"
                  ? "Garantii de confidentialitate"
                  : coin === "zcash"
                    ? "Nivel shielded"
                    : "Nivel de transparenta"}
              </div>
              {coin === "monero"
                ? <MoneroBadges info={txInfo} />
                : coin === "zcash"
                  ? <ZcashBadges info={txInfo} />
                  : <DashBadges info={txInfo} />}
              <div style={{ marginTop: 10, fontSize: 12, color: "var(--color-text-secondary)", fontStyle: "italic" }}>
                {coin === "monero"
                  ? "Monero garanteaza aceste proprietati pentru TOATE tranzactiile prin protocol."
                  : coin === "zcash"
                    ? "Confidentialitatea Zcash depinde de utilizarea pool-ului shielded; componentele transparente reduc scorul."
                    : "Dash este transparent by default. Confidentialitatea este optionala prin PrivateSend."}
              </div>
            </div>

            {/* Buton traseu A* — deschide pagina graf in tab nou de browser (toate cele 3 monede) */}
            {result.astar_available && (
              <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem" }}>
                <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 10 }}>
                  Analiza A* de trasabilitate
                </div>
                <div style={{ fontSize: 12, color: "var(--color-text-secondary)", marginBottom: 14, lineHeight: 1.5 }}>
                  {coin === "monero"
                    ? "Pentru fiecare input, A* caută drumul de cost minim (entropia ring-ului, în biți, din distribuția reală Monero) înapoi în timp până la o origine. Se deschide într-o filă nouă."
                    : coin === "zcash"
                      ? "Pentru fiecare input transparent, A* caută drumul de cost minim (incertitudine de interpretare change/plată, în biți, din euristici Blockchair) până la o origine coinbase sau la granița unui pool shielded. Se deschide într-o filă nouă."
                      : "A* caută drumul de cost minim înapoi prin graful de tranzacții (taint tracing) până la o origine deanonimizată — coinbase sau adresă reutilizată. Fiecare CoinJoin traversat ridică costul, fiindcă diluează taint-ul. Se deschide într-o filă nouă."}
                  {" "}Atenție: sunt euristici, bănuieli educate — nu dovezi ale fluxului de fonduri.
                </div>
                <button
                  onClick={() => window.open(`${cfg.api}/graph/${coin}/${txInfo.txid}`, "_blank", "noopener")}
                  style={{
                    width: "100%", padding: "12px 16px", cursor: "pointer",
                    background: cfg.color, color: "#fff", border: "none",
                    borderRadius: "var(--border-radius-lg)", fontSize: 13, fontWeight: 500,
                    display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                  }}
                >
                  Deschide traseul A* in fila noua
                  <span style={{ fontSize: 14, lineHeight: 1 }}>↗</span>
                </button>
              </div>
            )}

            {/* Tx info */}
            <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem" }}>
              <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 12 }}>
                Detalii tranzactie
              </div>
              <InfoGrid info={txInfo} coin={coin} privacy={priv} />

              {coin === "dash" && (
                <>
                  <AddressList label="Adrese input (expeditori vizibili)" addresses={txInfo.in_addresses} />
                  <AddressList label="Adrese output (destinatari vizibili)" addresses={txInfo.out_addresses} />
                  <AddressList label="Adrese reutilizate in aceeasi tranzactie" addresses={txInfo.reused_addresses} />
                  <WarningsBox warnings={txInfo.address_lookup_warnings} />
                </>
              )}

              {coin === "zcash" && (
                <>
                  <AddressList label="Adrese transparente input" addresses={txInfo.transparent_in_addresses} />
                  <AddressList label="Adrese transparente output" addresses={txInfo.transparent_out_addresses || txInfo.transparent_addresses} />
                  <AddressList label="Adrese reutilizate in aceeasi tranzactie" addresses={txInfo.reused_addresses} />
                  <WarningsBox warnings={txInfo.address_lookup_warnings} />
                </>
              )}

              {coin === "monero" && txInfo.rct_type_name && (
                <>
                  <div style={{ marginTop: 10 }}>
                    <div style={{ fontSize: 10, color: "var(--color-text-tertiary)", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 4 }}>Protocol</div>
                    <div style={{ fontSize: 12, color: "var(--color-text-primary)", fontWeight: 500 }}>{txInfo.rct_type_name}</div>
                  </div>
                  {(txInfo.payment_id_plain || txInfo.payment_id_enc) && (
                    <div style={{ marginTop: 10 }}>
                      <div style={{ fontSize: 10, color: "var(--color-text-tertiary)", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 4 }}>Payment ID</div>
                      <div style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "#A32D2D", wordBreak: "break-all" }}>
                        {txInfo.payment_id_plain || txInfo.payment_id_enc}
                      </div>
                    </div>
                  )}
                </>
              )}

              {coin === "zcash" && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ fontSize: 10, color: "var(--color-text-tertiary)", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 4 }}>Protocol</div>
                  <div style={{ fontSize: 12, color: "var(--color-text-primary)", fontWeight: 500 }}>
                    {txInfo.protocol || (txInfo.uses_orchard ? "Orchard" : txInfo.shielded_output_count > 0 || txInfo.shielded_spend_count > 0 ? "Sapling" : txInfo.joinsplit_count > 0 ? "Sprout" : "Transparent")}
                  </div>
                </div>
              )}

              <div style={{ marginTop: 10 }}>
                <div style={{ fontSize: 10, color: "var(--color-text-tertiary)", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 4 }}>TXID</div>
                <div style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "var(--color-text-secondary)", wordBreak: "break-all" }}>{txInfo.txid}</div>
              </div>
            </div>

            {/* Recommendations */}
            {priv.breakdown.some(f => f.points < 0) && (
              <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem" }}>
                <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 12 }}>
                  Recomandari
                </div>
                <Recommendations breakdown={priv.breakdown} />
              </div>
            )}

            {priv.warnings && priv.warnings.length > 0 && (
              <div style={{ background: "var(--color-background-primary)", border: "0.5px solid var(--color-border-tertiary)", borderRadius: "var(--border-radius-lg)", padding: "1.25rem" }}>
                <div style={{ fontSize: 11, color: "var(--color-text-tertiary)", letterSpacing: "0.08em", textTransform: "uppercase", marginBottom: 8 }}>
                  Warnings analiza
                </div>
                <WarningsBox warnings={priv.warnings} />
              </div>
            )}

            {/* Bibliografie — afisata cand backend-ul trimite sursele (Monero/Dash/Zcash) */}
            <Bibliografie bibliography={priv.bibliography} />

            <div style={{ textAlign: "center", fontSize: 11, color: "var(--color-text-tertiary)" }}>
              {result.in_demo_db ? "Tranzactie din dataset-ul demo" : "Tranzactie analizata live din blockchain"}
            </div>
          </div>
        );
      })()}

      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  );
}
