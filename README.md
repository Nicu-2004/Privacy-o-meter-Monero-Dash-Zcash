# Aplicație licență

Aplicație full-stack care cuantifică nivelul de confidențialitate al tranzacțiilor
pentru trei criptomonede axate pe confidențialitate: **Monero**, **Zcash** și **Dash**.
Fiecare tranzacție primește un scor de la 0 la 100 pe modelul „100 minus penalizări”,
împreună cu o analiză de trasabilitate bazată pe căutare euristică **A\***.

Proiect realizat în cadrul lucrării de licență *„Analiză comparativă a criptomonedelor
de confidențialitate: Monero, Zcash și Dash”*, Universitatea de Vest din Timișoara, 2026.

## Structura proiectului

```
proiect/
├── backend/
│   ├── monero.py
│   ├── dash.py
│   └── zcash.py
├── frontend/
│   └── PrivacyMeterUnified.jsx
├── scripts/
│   ├── BlockExtractorMonero.py
│   ├── MoneroTxidImporter.py
│   ├── BlockExtractorZcash.py
│   ├── TranzactionExtractorZcash.py
│   └── DashTxidImporter.py
└── databases/
    ├── monero.db
    ├── dash.db
    └── zcash.db
```

---

## Arhitectură

Sistemul are trei niveluri:

- **Frontend** (React.js): un singur fișier, `PrivacyMeterUnified.jsx`, care comută
  între cele trei monede și afișează scorul, factorii de penalizare și graful A\*.
- **Backend** (Python / Flask): trei servere independente, câte unul per monedă.
- **Noduri blockchain**: nodurile native ale fiecărei monede, rulate local în mediu
  de test și interogate live.

| Monedă | Backend | Port | Mediu  | Comunicare cu nodul        |
|--------|---------|------|--------|----------------------------|
| Monero | `monero.py` | 5002 | stagenet | JSON-RPC HTTP (port 38081) |
| Dash   | `dash.py`   | 5003 | testnet  | `dash-cli` (subproces)     |
| Zcash  | `zcash.py`  | 5004 | testnet  | `zcash-cli` (subproces)    |

---

## Cerințe

### Software
- Python 3.10+
- Node.js / npm 
- Nodurile native ale celor trei monede, sincronizate pe rețelele de test:
  - **monerod** pe stagenet, cu RPC pe portul 38081
  - **dashd** pe testnet, cu `txindex=1` activat
  - **zcashd** pe testnet, cu `txindex=1` activat

### Dependențe Python
Instalare:
```bash
pip install -r requirements.txt
```
(conține: `flask`, `flask-cors`, `requests`)

---

## Configurare noduri

Fiecare backend se conectează la nodul monedei sale. Pornirea nodurilor:

```bash
# Monero (stagenet)
monerod --stagenet --rpc-bind-port 38081 --detach

# Dash (testnet, cu txindex)
./dashd -testnet -daemon -txindex=1

# Zcash (testnet, cu txindex)
./src/zcashd -testnet -daemon -txindex=1
```

Pentru Dash și Zcash, opțiunea `txindex` este **obligatorie**: căutarea A\* are nevoie
să citească tranzacțiile-sursă pentru a urmări fondurile înapoi în timp.

Căile către utilitarele CLI sunt configurate la începutul fiecărui fișier:
- `zcash.py`: `ZCASH_CLI = "./src/zcash-cli"`
- `dash.py`: `DASH_CLI = "./dash-cli"`

Ajustați aceste căi în funcție de locația instalării proprii.

---
## Bază de date locală

Rutele de selecție a tranzacțiilor preiau identificatorii de tranzacții dintr-o bază
de date SQLite locală (`monero.db`, `dash.db`, `zcash.db`), populată în prealabil cu
tranzacții extrase din rețelele de test prin intermediul scripturilor de extracție.
Aceste baze de date au rol exclusiv auxiliar: ele facilitează testarea aplicației
fără a necesita sincronizarea completă a unui nod pentru fiecare criptomonedă. Scorarea
și analiza A\* nu depind de acestea, fiind realizate întotdeauna live, pe datele citite
în timp real din nod la momentul cererii.

---

## Pornire

Fiecare backend se pornește separat, cu nodul corespunzător deja sincronizat:

```bash
cd proiect/backend
python monero.py    # http://localhost:5002
python dash.py      # http://localhost:5003
python zcash.py     # http://localhost:5004
```

Frontend-ul (`PrivacyMeterUnified.jsx`) se rulează într-un proiect React standard și
se conectează la aceste porturi.

---

## Rute API

Fiecare backend expune același set de rute REST (înlocuiți `<moneda>` cu `monero`,
`dash` sau `zcash`):

| Rută | Descriere |
|------|-----------|
| `GET /api/score/<moneda>/<txid>` | Scorul de confidențialitate + defalcarea pe factori |
| `GET /api/astar/<moneda>/<txid>` | Rezultatul căutării A\* (graf, costuri, verdict) în JSON |
| `GET /graph/<moneda>/<txid>`     | Pagină HTML cu arborele A\* randat ca SVG |
| `GET /api/random`                | Un txid non-coinbase aleatoriu, pentru testare rapidă |
| `GET /api/txids`                 | Lista txid-urilor disponibile în baza locală |
| `GET /api/health`                | Starea nodului și înălțimea blocului curent |

---
## Scripturi de extracție

Folderul `scripts/` conține utilitarele cu care au fost extrase tranzacțiile de test
din rețelele fiecărei monede. Acestea citesc blocuri și tranzacții direct din nodurile
sincronizate și produc seturile de date folosite în evaluare, asigurând reproductibilitatea:
orice tranzacție folosită în lucrare poate fi re-extrasă pornind de la un nod sincronizat.

Toate scripturile presupun că nodul corespunzător rulează local (vezi secțiunea
„Configurare noduri").

### Monero

**`BlockExtractorMonero.py`** — extrage blocuri și tranzacții dintr-un interval, prin
apeluri JSON-RPC directe către `monerod` (stagenet), și le salvează într-un fișier JSON
detaliat (inputuri, outputuri, ring size, tip RingCT, Bulletproofs, payment ID etc.).

```bash
python3 BlockExtractorMonero.py <bloc_start> <bloc_end> [--output fisier.json]
# Exemplu:
python3 BlockExtractorMonero.py 100 200 --output monero_blocks.json
```

**`MoneroTxidImporter.py`** — citește fișierul JSON generat mai sus și importă în baza
de date SQLite doar identificatorii tranzacțiilor non-coinbase.

```bash
python3 MoneroTxidImporter.py <blocks.json> [monero.db]
# Exemplu:
python3 MoneroTxidImporter.py monero_blocks.json monero.db
```

### Zcash

**`BlockExtractorZcash.py`** — extrage blocuri dintr-un interval prin `zcash-cli`
(testnet) și le salvează, cu detalii de tranzacție, într-un fișier text.

```bash
python3 BlockExtractorZcash.py <bloc_start> <bloc_end> [output.txt]
# Exemplu:
python3 BlockExtractorZcash.py 3000000 3000005 blocks.txt
```

**`TranzactionExtractorZcash.py`** — citește fișierul de blocuri generat mai sus,
extrage toate identificatorii de tranzacții (txid) unici și preia detaliile complete
ale fiecărei tranzacții prin `zcash-cli`, salvându-le într-un fișier text.

```bash
python3 TranzactionExtractorZcash.py <blocks.txt> [output.txt]
# Exemplu:
python3 TranzactionExtractorZcash.py blocks.txt Transactions.txt
```

### Dash

**`DashTxidImporter.py`** — scanează cele mai recente blocuri direct din nodul Dash
(testnet) prin `dash-cli` și importă identificatorii tranzacțiilor non-coinbase de tip
standard în baza de date SQLite. Numărul de blocuri scanate este configurabil în script
(variabila `N_BLOCKS`).

```bash
python3 DashTxidImporter.py [dash.db]
# Exemplu:
python3 DashTxidImporter.py dash.db
```

### Fluxul de lucru

Pe scurt, pentru a (re)genera datele de test ale unei monede:

1. Porniți nodul corespunzător, sincronizat pe rețeaua de test.
2. Rulați extractorul de blocuri (Monero / Zcash) pentru a obține datele brute.
3. Rulați importatorul de txid-uri pentru a popula baza de date SQLite.
4. Porniți backend-ul aplicației, care va putea selecta și analiza aceste tranzacții.

În cazul Dash, pașii 2 și 3 sunt comasați: `DashTxidImporter.py` citește direct din nod
și populează baza de date într-o singură rulare.
