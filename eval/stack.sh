#!/usr/bin/env bash
# Starts/stops the full UploadGuard stack for evaluation (spec §14): orchestrator in a
# delegated cgroup scope, ug-api and ug-serve, using eval/policies (the three shipped
# profiles plus the sanitize-mode "icons" profile) and eval-sized rate limits.
# PIDs and logs live in eval/.run/ (git-ignored). Nothing is ever deleted: stopped
# services just leave an empty PID file.
set -euo pipefail
cd "$(dirname "$0")/.."
RUN=eval/.run
mkdir -p "$RUN"
set -a; source deploy/dev.env; set +a
export UG_POLICY_DIR="$PWD/eval/policies" UG_RL_KEY_RPM=100000 UG_RL_TENANT_RPM=100000 \
       UG_RL_TENANT_BYTES_PER_MIN=$((64 << 30)) UG_SYNC_WAIT_MS=20000

stop() {
  for p in api serve orchestrator; do
    f="$RUN/$p.pid"
    if [[ -s "$f" ]]; then
      pid="$(cat "$f")"
      kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
      : >"$f"
    fi
  done
}

case "${1:-}" in
start)
  stop
  setsid systemd-run --user --scope -q -p Delegate=yes "$PWD/bin/ug-orchestrator" serve >"$RUN/orchestrator.log" 2>&1 &
  echo $! >"$RUN/orchestrator.pid"
  setsid "$PWD/bin/ug-api" >"$RUN/api.log" 2>&1 &
  echo $! >"$RUN/api.pid"
  setsid "$PWD/bin/ug-serve" >"$RUN/serve.log" 2>&1 &
  echo $! >"$RUN/serve.pid"
  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null http://127.0.0.1:8090/readyz 2>/dev/null; then echo "stack ready"; exit 0; fi
    sleep 1
  done
  echo "stack not ready; see $RUN/*.log" >&2
  exit 1
  ;;
stop)
  stop
  echo "stack stopped"
  ;;
key)
  bin/ugctl apikey create --tenant t_eval --scopes files:write,files:read,ingest:read
  ;;
*)
  echo "usage: eval/stack.sh start|stop|key" >&2
  exit 1
  ;;
esac
