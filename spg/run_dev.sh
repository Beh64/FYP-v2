#!/usr/bin/env bash
# Starts every SPG service on this machine without Docker (SQLite databases and in-memory counters by default;
# set DATABASE_URL and VAULT_DATABASE_URL to use Postgres, and REDIS_URL to use Redis).
# Works in bash on macOS, Linux, WSL and Git Bash on Windows.
# Usage: ./run_dev.sh start | stop | status      Logs and databases go to .run/
set -u
cd "$(dirname "$0")"
# Paths handed to Python must be Windows-style (C:/Users/...) under Git Bash, and plain Unix paths elsewhere.
ROOT="$(pwd -W 2>/dev/null || pwd)"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) DEFAULT_PY=python ;; *) DEFAULT_PY=python3 ;; esac
PY="${PYTHON:-$DEFAULT_PY}"
command -v "$PY" >/dev/null 2>&1 || PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || { echo "Python 3.11 or newer was not found. Install it, or set PYTHON=/path/to/python."; exit 1; }
[ -n "${EXTRA_PYTHONPATH:-}" ] && export PYTHONPATH="$EXTRA_PYTHONPATH"   # optional: extra library folders (use ; on Windows, : elsewhere)
export SEALING_SECRET="${SEALING_SECRET:-dev-sealing-secret-change-me}"     # spg-api and spg-worker only
export SERVICE_KEY="${SERVICE_KEY:-dev-service-key-change-me}"                # signs calls from spg-api to spg-vault (both need it)
export DEMO_KEY_SECRET="${DEMO_KEY_SECRET:-sk_test_demo_secret_do_not_use_in_production}"
# The acquirer (an outside party) has its own folder and its own key; SPG reads only its published public key from there.
ACQ_KEY="${ACQUIRER_KEY:-dev-acquirer-key-change-me}"    # given only to the vault and the acquirer
export ACQUIRER_PUBLIC_KEY_FILE="$ROOT/.run/acquirer/acquirer_public.pem"
mkdir -p .run

start_one() {  # name dir command...
  name=$1; dir=$2; shift 2
  ( cd "$dir" && exec nohup "$@" > "$ROOT/.run/$name.log" 2>&1 ) &   # exec: the saved pid is the service itself
  echo $! > ".run/$name.pid"
}

case "${1:-start}" in
  start)
    VAULT_SEALING_SECRET="${VAULT_SEALING_SECRET:-dev-vault-sealing-secret-change-me}" ACQUIRER_KEY="$ACQ_KEY" \
    VAULT_DATABASE_URL="${VAULT_DATABASE_URL:-sqlite:///$ROOT/.run/vault_db.sqlite}" ACQUIRER_URL=http://127.0.0.1:8002 ACQUIRER_TIMEOUT="${ACQUIRER_TIMEOUT:-4}" \
      start_one vault vault env -u SEALING_SECRET "$PY" -m uvicorn app.main:app --port 8001 --log-level warning
    ACQUIRER_DATABASE_URL="sqlite:///$ROOT/.run/acquirer.sqlite" API_INTERNAL_URL=http://127.0.0.1:8000 \
      ACQUIRER_TIMEOUT_SLEEP="${ACQUIRER_TIMEOUT_SLEEP:-8}" ACQUIRER_SECRETS_DIR="$ROOT/.run/acquirer" ACQUIRER_KEY="$ACQ_KEY" \
      start_one acquirer acquirer_sim env -u SEALING_SECRET -u SERVICE_KEY "$PY" -m uvicorn app.main:app --port 8002 --log-level warning
    export TRUST_PROXY=1 DEV_INBOX=1 ALLOW_PRIVATE_WEBHOOKS=1 DATABASE_URL="${DATABASE_URL:-sqlite:///$ROOT/.run/spg_db.sqlite}" \
      WEBHOOK_DELAY_SCALE="${WEBHOOK_DELAY_SCALE:-0.05}" RECONCILE_AFTER="${RECONCILE_AFTER:-5}"
    start_one api api "$PY" -m uvicorn app.main:app --port 8000 --log-level warning
    start_one worker api "$PY" -m app.worker
    SPG_API_URL=http://127.0.0.1:8000 SPG_KEY_ID=pk_test_demostore SPG_SECRET="$DEMO_KEY_SECRET" \
      STORE_PUBLIC_URL=http://localhost:8003 \
      start_one store demo_store "$PY" -m uvicorn app.main:app --port 8003 --log-level warning
    echo "started: api :8000  vault :8001  acquirer :8002  demo store :8003  (logs in .run/)" ;;
  stop)
    for f in .run/*.pid; do
      [ -f "$f" ] || continue
      pid=$(cat "$f"); kill "$pid" 2>/dev/null
      for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done   # wait for it to exit and free its port
      kill -9 "$pid" 2>/dev/null; rm -f "$f"
    done
    echo stopped ;;
  status)
    curl -s -o /dev/null -w "api: %{http_code}\n" http://127.0.0.1:8000/api/health || echo "api: down"
    for p in 8001 8002 8003; do curl -s -o /dev/null -w "port $p: %{http_code}\n" "http://127.0.0.1:$p/health" || echo "port $p: down"; done ;;
esac
