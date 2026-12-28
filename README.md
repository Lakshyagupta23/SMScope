# SecureMailScope: Passive Email Cryptography & PCAP Forensics Console

[![CI](https://github.com/Lakshyagupta23/SMScope/actions/workflows/ci.yml/badge.svg)](https://github.com/Lakshyagupta23/SMScope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live-Vercel-46E3B7.svg)](https://sm-scope.vercel.app)

**Smart India Hackathon 2026 | Problem Statement 26159 | NTRO**

SecureMailScope is a full-stack forensic analysis platform for inspecting email traffic captures (SMTP, IMAP, POP3) and TLS handshakes. Built around strict **Error Honesty**, the backend operates as a passive, scoped PCAP assessment API with fail-closed authentication, explicit degraded states when optional capabilities are unavailable, and separately authenticated response actions.

For an explicit breakdown of platform boundaries and known limitations, see [LIMITATIONS.md](./LIMITATIONS.md).

## Key Features

- **Scoped PCAP Ingestion & Stream Reconstruction**: Uploads completed `.pcap`/`.pcapng` files (50 MB default cap enforced by `BodyLimitMiddleware`) and reconstructs email/TLS sessions using `pyshark` and `tshark`.
- **Cryptographic & Certificate Audit**: Inspects TLS versions, cipher suites, Perfect Forward Secrecy (PFS), STARTTLS negotiation, and X.509 certificates (`cryptography`, `pyOpenSSL`) with structured session risk scoring.
- **Fail-Closed Auth & CORS Hardening (`backend/api_auth.py`)**: Enforces `hmac.compare_digest` Bearer token validation via `SECUREMAILSCOPE_API_TOKEN`, checks `ALLOWED_ORIGINS` (disallowing `*`), and blocks remote hosts or dangerous operations when no backend token is configured. `GET /api/health` remains unauthenticated for platform health checks, and the frontend no longer bundles `VITE_API_TOKEN`.
- **SQLite Persistence (WAL Mode)**: Persists analysis sessions and audit records in SQLite with `WAL` journaling, `synchronous=NORMAL`, and a 30s `busy_timeout`, plus cross-tab WebSocket snapshot sync on database flush.
- **Forensic Exports**: Generates downloadable reports via `GET /api/report/{kind}` in `json`, `html`, `pdf` (ReportLab), `ids` (`.rules` Suricata rules), and `stix` (`.json` STIX bundle) formats.
- **Opt-In Experimental ML & Optional Modules**:
  - `backend/anomaly_detector.py` treats ML as **strictly opt-in** (`SECUREMAILSCOPE_ML_ENABLED`) and requires a reviewed `IsolationForest` bundle with an explicit 64-char SHA-256 pin (`SECUREMAILSCOPE_ML_SHA256`). Legacy pickle artifacts are not auto-loaded.
  - `yara-python` payload scanning is optional; `/api/health` reports actual module availability.
  - Continuity-safe live NIC capture is currently marked unavailable in the API; upload completed captures instead.

## Architecture & Tech Stack

### Frontend (`frontend/`)
- React 19, TypeScript 6, Vite 8, Tailwind CSS 4
- Lucide React, Recharts, Framer Motion
- Interactive views: `TargetMatrix`, `ThreatTopology`, `GlobalMap`, `PCAPIngest` (drag-and-drop + 50 MB validation), `ThreatHub`, `DatabaseBrowser`, `ForensicModal`, `RemediationModal`, `SystemConfig`, and `ReportDownloads`

### Backend (`backend/`)
- FastAPI (`v2.1.0`), Uvicorn, WebSockets, SQLAlchemy, SQLite
- `pyshark` / `tshark`, `scapy`, `cryptography`, `pyOpenSSL`, `reportlab`
- Optional: `scikit-learn` / `joblib` (opt-in pinned bundle), `yara-python`

## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Unauthenticated readiness check (DB, `tshark`/`pyshark`, optional modules) |
| `WS` | `/ws/stream` | Real-time analysis snapshots and session updates |
| `POST` | `/api/pcap/upload` | Upload and analyze a `.pcap` / `.pcapng` capture |
| `POST` | `/api/pcap/demo` | Evaluates synthetic demo scenarios (RFC 5737 IPs, tagged `synthetic`) |
| `GET` | `/api/sessions/history` | Retrieve stored session history |
| `DELETE` | `/api/sessions/flush` | Clear session analysis history (retains response audit) |
| `GET` | `/api/report/{kind}` | Export report (`json`, `html`, `pdf`, `ids`, `stix`) |
| `POST` | `/api/soar/deploy` | Authenticated SOAR/IPS response action |
| `POST` | `/api/soar/rollback` | Authenticated rollback of a response action |
| `POST` | `/api/capture/start`, `/api/pcap/sniff/start` | Live capture endpoints (currently returns unavailable status) |
| `POST` | `/api/capture/stop`, `/api/pcap/sniff/stop` | Stop live capture endpoints |

## Repository Structure

```text
.
├── backend/
│   ├── main.py                  # FastAPI app (v2.1.0), middleware, routes, WS
│   ├── api_auth.py              # Fail-closed Bearer token & origin authorization
│   ├── database.py              # SQLite WAL persistence & readiness checks
│   ├── anomaly_detector.py      # Opt-in SHA-256-pinned IsolationForest module
│   ├── certificate_analyzer.py  # X.509 & TLS parameter analysis
│   ├── parser_streams.py        # TCP/email stream reconstruction
│   ├── pcap_parser.py           # PyShark / TShark capture parser
│   ├── report_generator.py      # JSON, HTML, PDF, Suricata, STIX exporters
│   ├── risk_engine.py           # Session scoring engine
│   ├── ips_engine.py            # Active response engine (dry-run by default in Docker)
│   ├── yara_engine.py           # Optional YARA payload inspection
│   ├── threat_intel.py          # Offline / external threat intel hooks
│   ├── demo_capture.pcap        # Sample PCAP capture
│   ├── SIH_Final_Demo.pcap      # Bundled SIH demo PCAP capture
│   ├── requirements.txt         # Direct Python dependencies
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── App.tsx              # Main dashboard shell & WS reconnect logic
│   │   ├── components/          # Matrix, Topology, Map, Ingest, Modals, Config
│   │   └── lib/                 # API client (no bundled token) & session helpers
│   ├── package.json
│   └── tests/
├── docker-compose.yml           # Offline-safe containerized deployment
├── render.yaml                  # Render backend Docker service blueprint
├── LIMITATIONS.md               # Honest capabilities & degraded-state contract
└── README.md
```

## Local Development

### Prerequisites

- **Python** 3.12+ (audited on Python 3.14; see `backend/requirements.txt`)
- **Node.js** 20+ & npm
- **TShark / Wireshark CLI** (required for PCAP dissection via `pyshark`)

### Backend Setup

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# Configure local backend environment (never commit backend/.env)
# Set SECUREMAILSCOPE_API_TOKEN for remote/dangerous operations
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

Runs at [http://localhost:5173](http://localhost:5173).

### Verification & Tests

```bash
# Frontend
cd frontend
npm run lint      # oxlint
npm test          # node --test tests/*.test.mjs
npm run build     # tsc -b && vite build

# Backend
cd backend
pytest
```

## Environment Variables (Backend)

| Variable | Description |
| :--- | :--- |
| `SECUREMAILSCOPE_API_TOKEN` | Bearer token required for remote API access and dangerous actions. |
| `ALLOWED_ORIGINS` | Comma-separated allowed browser origins (`*` is rejected). |
| `SECUREMAILSCOPE_DATABASE_URL` | SQLite URL (defaults locally; `sqlite:////tmp/securemailscope.db` in `render.yaml`). |
| `HOST` / `PORT` | Bind address and port (default `8000`). |
| `MAX_PCAP_SIZE` | Upload cap in bytes (default `52428800` / 50 MB). |
| `IPS_DRY_RUN` / `ENABLE_ACTIVE_RESPONSE` | Safety toggles for response execution (`1` / `0` in `docker-compose.yml`). |
| `ENABLE_BULK_INGEST` | Enables directory watchdog ingestion when set to `1`. |
| `SECUREMAILSCOPE_ML_ENABLED` | Set to `1` to opt in to experimental IsolationForest loading. |
| `SECUREMAILSCOPE_ML_MODEL` / `SECUREMAILSCOPE_ML_SHA256` | Path and required 64-char SHA-256 pin for the reviewed ML bundle. |

## Deployment

- **Backend (Render)**: Configured via `render.yaml` (`securemailscope-backend`, Docker build from `./backend/Dockerfile`, health check at `/api/health`).
- **Frontend (Vercel)**: Deployed from `frontend/` with no `VITE_API_TOKEN` embedded in the client bundle. Users authenticate at runtime when connecting to a token-protected backend.
- **Docker Compose**: Run `SECUREMAILSCOPE_API_TOKEN=change-me docker compose up --build` for an offline-safe local stack with `cap_drop: ALL`, `IPS_DRY_RUN=1`, and `ENABLE_ACTIVE_RESPONSE=0`.

### Demo Captures

Two sample captures are bundled under `backend/`:
- `backend/demo_capture.pcap`
- `backend/SIH_Final_Demo.pcap`

---
*Developed by Team Lakshya for Smart India Hackathon 2026.*
