#!/usr/bin/env bash
# Runs the plugin of this checkout against its emulator, behind the CCF plugin harness:
#
#   e2e/check.sh collect                    does the plugin read everything, to the last page of every list?
#   e2e/check.sh policies RUN REPO-FOLDER   do the policies of a repo say what e2e/scenarios/<repo>/ expects?
#
# RUN is a configuration of e2e/plugin.yaml. REPO-FOLDER is a checkout of a policy repo, and its folder has the repo's name.
# "policies" needs harness and harness-policy of one release in PATH, and the CCF agent. OUT is the folder for the
# reports, which must not have those of another run.
set -euo pipefail

mode="${1:?collect or policies}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
out="${OUT:-$work/reports}"
emulator=""
finish() {
  if [ -n "$emulator" ]; then
    kill "$emulator" 2>/dev/null || true
    wait "$emulator" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap finish EXIT

# start NAME starts the emulator with a scenario, on a free port that it chooses, and sets "address".
start() {
  go build -C "$root/emulator" -o "$work/emulator" ./cmd
  "$work/emulator" --listen 127.0.0.1:0 --creds-out "$work/creds.json" --scenario "$1" 2> "$work/emulator.log" &
  emulator=$!
  address=""
  for _ in $(seq 100); do
    address="$(sed -n 's/^emulator: serves .* on \(http:[^,]*\),.*/\1/p' "$work/emulator.log")"
    if [ -n "$address" ]; then return; fi
    sleep 0.1
  done
  cat "$work/emulator.log" >&2
  exit 3
}

case "$mode" in
collect)
  go -C "$root" mod download # the harness runs the tests without the network
  start many
  go -C "$root/emulator" tool harness run --contract "$root/emulator" --upstream "$address" --creds "$work/creds.json" \
    --coverage read --out "$out" -- go -C "$root/integration" test -count=1 ./collect
  ;;
policies)
  run="${2:?a run of e2e/plugin.yaml}"
  policies="$(cd "${3:?the folder of a policy repo}" && pwd)"
  scenarios="$root/e2e/scenarios/$(basename "$policies")"
  go build -C "$root" -o "$work/plugin" .
  start baseline
  harness policy check --contract "$root/emulator" --upstream "$address" --creds "$work/creds.json" \
    --checks "$scenarios/checks.json" --agent "${AGENT:-$(command -v agent)}" --plugin "$work/plugin" \
    --policies "$policies/policies" --config "$root/e2e/plugin.yaml" --run "$run" --out "$out" "$scenarios"/*/*.yaml
  ;;
*)
  echo "collect or policies, not $mode" >&2
  exit 2
  ;;
esac
