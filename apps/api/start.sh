#!/usr/bin/env sh
set -eu

PORT="${PORT:-8000}"

arq app.worker.WorkerSettings &
WORKER_PID=$!

cleanup() {
    kill "${WORKER_PID}" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

uvicorn app.main:app --host 0.0.0.0 --port "${PORT}"
