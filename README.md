# LogWatch — AI-Powered Security Log Monitoring & Threat Detection Platform

LogWatch is a defensive security log monitoring and incident investigation platform. It ingests application, syslog/SSH, JSON-line, and key-value server logs, extracts structured security events using a Python parsing engine, evaluates deterministic threat detection rules, persists records per user in **Cloud SQL for PostgreSQL**, and provides optional **Gemini AI** incident explanations alongside analyst triage workflows.

---

## Core Features

- **Multi-Format Python Log Parsing**: Parses standard timestamped application logs, Linux `syslog`/`auth.log` entries, JSON lines, and key-value logs while preserving unstructured lines safely without fabricating missing fields.
- **Deterministic Threat Detection Engine**: Six configurable rules in Python (`backend/app/detection/rules.py`):
  1. Repeated Failed Login Attempts
  2. Possible Brute-Force Activity (including follow-up successful login correlation)
  3. Suspicious Login Activity (login after failures & concurrent multi-IP logins)
  4. Privilege-Related Activity (`privilege_escalation`, `privilege_change`, `unauthorized_access`, `admin_access`)
  5. Application Error Spikes
  6. Multiple Accounts Targeted (password spraying / enumeration)
- **Incident Triage & CSV Reporting**: Track alerts (`Open`, `Investigating`, `Resolved`), attach investigation notes, inspect correlated log timelines, and export formula-safe CSV security reports.
- **Optional Server-Side AI Explanations**: Uses Google Gemini via the `@google/genai` SDK on sanitized incident excerpts only. All parsing, detection, and dashboards operate fully even if `GEMINI_API_KEY` is absent.
- **User Isolation & Cloud Persistence**: Google Sign-In via **Firebase Authentication** with cryptographic ID token verification (`firebase-admin`) and strict per-user isolation in **Cloud SQL for PostgreSQL** via **Drizzle ORM**.

---

## Architecture

```text
React + TypeScript + Vite + Tailwind + Recharts Frontend
        │  (Firebase Google Auth ID Token via Authorization: Bearer)
        ▼
Express Backend (server.ts)
        ├── Firebase Admin Token Verification (src/middleware/auth.ts)
        ├── Drizzle ORM + pg.Pool ──▶ Cloud SQL for PostgreSQL (src/db/)
        ├── Python Parser & Detection Engine (backend/cli_bridge.py)
        └── Server-side Gemini Incident Analysis (@google/genai)
```

---

## Getting Started

### Prerequisites

- Node.js 22+
- Python 3.11+
- Cloud SQL for PostgreSQL (or local PostgreSQL matching `SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME`)
- `firebase-applet-config.json` configured for Firebase Authentication

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` for local development:

```bash
cp .env.example .env
```

See `.env.example` for all required Cloud SQL (`SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME`, `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD`), `GEMINI_API_KEY`, `APP_URL`, and `CORS_ORIGINS` variables.

### 3. Push Database Schema

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
```

If migrating historical data from an existing local SQLite file (`data/logwatch.db`) into PostgreSQL without modifying the SQLite file:

```bash
npx tsx scripts/migrate-sqlite-to-pg.ts
```

### 4. Run the Application

Development server (Express + Vite on port `3000`):

```bash
npm run dev
```

Production build & server:

```bash
npm run build
NODE_ENV=production npm start
```

---

## Testing

### Python Parser & Detection Unit Tests

```bash
python3 -m unittest backend/tests/test_logwatch.py -v
```

### TypeScript & Production Build Verification

```bash
npm run lint
npm run build
```

### Sample Test Dataset

Use `sample_data/simulated_security.log` (or click **Load Simulated Dataset** inside the Upload Logs modal) and compare against `sample_data/expected_detections.md` to verify all 6 deterministic rules and 9 expected alerts.
