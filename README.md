# VibeGuard

Hybrid security and product-quality scanner for AI-generated ("vibe-coded") web applications—streaming live audits, agent-ready fix prompts, and an isolated product viability scorecard.

![Next.js 15](https://img.shields.io/badge/Next.js-15-000000?style=flat&logo=next.js)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111+-009688?style=flat&logo=fastapi&logoColor=white)
![Redis / ARQ](https://img.shields.io/badge/Redis-ARQ-DC382D?style=flat&logo=redis&logoColor=white)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat&logo=postgresql&logoColor=white)
![Semgrep OSS](https://img.shields.io/badge/Semgrep-OSS-2CDBA4?style=flat)
![Trivy](https://img.shields.io/badge/Trivy-FS-1904DA?style=flat)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat&logo=docker&logoColor=white)
![Chrome MV3](https://img.shields.io/badge/Extension-Chrome%20%2F%20Edge%20MV3-4285F4?style=flat)

## Core Capabilities

- **Mode A — Live URL Scanner**: SSRF-guarded HTTP posture checks (HSTS, CSP, CORS, cookies), client JS bundle secret/entropy scraping, and passive exposure probes (`/.env`, `/.git/config`, `/swagger.json`).
- **Mode B — Repo & ZIP Deep Audit**: Zero-execution read-only sandbox combining custom Semgrep rulepacks (Next.js, Supabase RLS, Express/FastAPI), secret entropy detection, npm/PyPI slopsquatting checks, `trivy fs` CVE/IaC scanning, and an AST-sliced multi-provider LLM logic auditor (IDOR, access control) with deduplicated **Copy Fix Prompts**.
- **Mode C — Product & Uniqueness Report**: Strictly separated executive scorecard rating Meaningfulness, Uniqueness, UX Modernity, and deterministic Security Posture (`0–100`) with actionable `Risk — Mitigation` guidance.
- **GitHub Auth & Persistent History**: Optional GitHub Sign-In (Auth.js v5) with a searchable repository picker and PostgreSQL-backed **My Scans** history while keeping anonymous scans fully open.
- **Chrome / Edge Side Panel Extension (MV3)**: Zero-build side panel in [apps/extension/](apps/extension/README.md) that auto-detects the active tab's Live URL or GitHub repo, streams scan progress, lists Critical/High findings, and deep-links directly into the full report (`/?scan=<id>`).

## Engineering Highlights

- **Defense-in-Depth**: Dual-stage DNS-resolved SSRF blocking (`127.0.0.0/8`, RFC 1918, `169.254.169.254`), zero-execution static ingestion with zip-slip/symlink rejection, and non-root `HEALTHCHECK` containers (**100/100** on VibeGuard's own self-scan).
- **Resilience & Quota Safety**: Atomic Redis Lua per-IP rate limiting (`429` + `Retry-After`), fail-closed tenant-scoped scan caching (`force_rescan` supported), hard ARQ timeouts, and batched LLM retries with graceful fallback.
- **Verified**: 62 automated unit/integration tests (`pytest`), `ruff`, strict TypeScript (`tsc --noEmit`), and 0 `npm audit` vulnerabilities.

## Architecture

```mermaid
flowchart LR
    Web["Next.js 15 UI /<br/>MV3 Side Panel"] -->|REST / SSE| API["FastAPI Gateway<br/>SSRF · Rate Limit · Cache"]
    API --> Redis[("Redis / ARQ")]
    API --> PG[("PostgreSQL")]
    Redis --> Worker["Isolated Worker<br/>Semgrep · Secrets · npm/PyPI · Trivy · LLM"]
    Worker -.->|Live Progress & ScanReport| Redis
```

```text
vibeguard/
├── apps/web/                   # Next.js 15 workbench, Auth.js v5 GitHub sign-in & /scans
├── apps/api/                   # FastAPI gateway, SSRF guard, SSE stream, ARQ worker, Postgres store
├── apps/extension/             # Zero-build Chrome/Edge MV3 Side Panel extension
├── services/scanner-static/    # Semgrep rules, secret entropy, registry audit, Trivy
├── services/scanner-semantic/  # AST slicer, multi-provider LLM auditor, Mode C analyzer
├── shared/schemas/             # Unified Pydantic v2 Finding & ScanReport models
├── deploy/nginx/               # Production HTTPS + unbuffered SSE proxy config
└── docker-compose*.yml / render.yaml
```

## Quick Start

```bash
cp .env.example .env
docker compose up --build
```

| Service | Local URL |
| --- | --- |
| Web Workbench (includes 1-click **Try Sample Scan**) | http://localhost:3000 |
| FastAPI Health / OpenAPI | http://localhost:8000/health · `/docs` |

## Browser Extension (Chrome / Edge)

Open `chrome://extensions` (or `edge://extensions`) → enable **Developer mode** → click **Load unpacked** → select `apps/extension/`. Toggle between Production and Local (`:8000`) API inside the panel's gear menu (see [apps/extension/README.md](apps/extension/README.md)).

## Production Deployment

- **VPS (Docker + Nginx)**: `cp .env.prod.example .env.prod && docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build` (internal-only Postgres/Redis, loopback-bound API/Web, SSE-safe [deploy/nginx/vibeguard.conf](deploy/nginx/vibeguard.conf)).
- **Render + Neon + Upstash**: Deploy via [render.yaml](render.yaml) (`/app/start.sh` runs ARQ + FastAPI together; `config.py` handles Neon TLS and Upstash `rediss://` natively).

## Development & Verification

```bash
# Tests & linters (Python 3.11+, Node 20+)
PYTHONPATH=.:apps/api:services/scanner-static:services/scanner-semantic pytest apps/api/tests -v
ruff check .
npm --prefix apps/web run lint && npm --prefix apps/web run typecheck && npm --prefix apps/web run build

# Regenerate JSON Schemas from shared/schemas/finding.py
PYTHONPATH=. python shared/schemas/export_json_schema.py
```
