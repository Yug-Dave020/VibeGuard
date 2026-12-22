# VibeGuard

Hybrid security and product-quality scanner for AI-generated ("vibe-coded") web applications.

![Next.js 14](https://img.shields.io/badge/Next.js-14-000000?style=flat&logo=next.js)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111+-009688?style=flat&logo=fastapi&logoColor=white)
![Redis / ARQ](https://img.shields.io/badge/Redis-ARQ-DC382D?style=flat&logo=redis&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat&logo=postgresql&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-OSS-2CDBA4?style=flat)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat&logo=docker&logoColor=white)

## Core Capabilities

- **Mode A — Live URL Scanner**: Probes deployed web apps through an SSRF-guarded gateway for runtime misconfigurations, exposed endpoints, and security header gaps.
- **Mode B — Repo/ZIP Static & Slopsquat Audit**: Combines Semgrep OSS, secret entropy detection, and npm/PyPI registry verification to catch vulnerabilities and hallucinated dependencies.
- **Mode C — Product & Uniqueness Report**: Evaluates template similarity, UX quality, and differentiation in a report section strictly separated from security findings.

## Architecture

```text
vibeguard/
├── apps/
│   ├── web/               # Next.js 14 (App Router, TypeScript, Tailwind CSS)
│   └── api/               # FastAPI gateway, SSRF guard, SSE stream, ARQ worker
├── services/
│   ├── scanner-static/    # Semgrep OSS, secret entropy, npm/PyPI checks
│   └── scanner-semantic/  # LLM security auditor & product/UX analyzer
├── shared/
│   └── schemas/           # Pydantic v2 models & JSON Schemas
├── evals/                 # Ground-truth dataset & benchmark harness
└── docker-compose.yml
```

## Quick Start

```bash
cp .env.example .env
docker compose up --build
```

| Service | Endpoint |
| --- | --- |
| Web UI | http://localhost:3000 |
| API Health | http://localhost:8000/health |
| OpenAPI Docs | http://localhost:8000/docs |
| PostgreSQL | `localhost:5432` |
| Redis | `localhost:6379` |

## Local Development

Requires Python 3.11+ and Node.js 18+ (plus PostgreSQL 16 and Redis 7 for persistence and worker jobs).

```bash
# API gateway
python -m venv .venv
pip install -r apps/api/requirements.txt
PYTHONPATH=. uvicorn app.main:app --app-dir apps/api --reload

# ARQ worker
PYTHONPATH=.:apps/api arq app.worker.WorkerSettings

# Web UI
npm --prefix apps/web install && npm --prefix apps/web run dev
```

## Shared Schemas

Regenerate JSON Schemas from `shared/schemas/finding.py`:

```bash
PYTHONPATH=. python shared/schemas/export_json_schema.py
```
