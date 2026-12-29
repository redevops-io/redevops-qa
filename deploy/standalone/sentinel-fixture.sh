#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
# Isolated qualification of the shipped CLI journey. Never register targets or approve service runs.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd -P)"
out="${1:?pass a new evidence directory}"
mode="${2:-fixture}"
case "$mode" in
  fixture) export QA_SENTINEL_DEMO=1 QA_SENTINEL_PROBE=0; plan=edge-sentinel-fixture-plan.json ;;
  enforcement-unavailable) export QA_SENTINEL_DEMO=0 QA_SENTINEL_PROBE=1; plan=edge-sentinel-enforcement-plan.json ;;
  *) echo "Use fixture or enforcement-unavailable" >&2; exit 2 ;;
esac
mkdir "$out"
out="$(cd "$out" && pwd -P)"
for ref in "${QA_FIXTURE_IMAGE:?set QA_FIXTURE_IMAGE}" "${SENTINEL_FIXTURE_IMAGE:?set SENTINEL_FIXTURE_IMAGE}"; do
  [[ "$ref" =~ @sha256:[a-f0-9]{64}$ ]] || { echo "Immutable image reference required" >&2; exit 2; }
  echo "$ref" >> "$out/images.txt"
  docker image inspect "$ref" --format '{{.Id}} {{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' >> "$out/images.txt"
done
project="qa-sentinel-$(openssl rand -hex 6)"
export QA_FIXTURE_TOKEN="$(openssl rand -hex 32)" SENTINEL_FIXTURE_PASSWORD="$(openssl rand -hex 32)"
export SENTINEL_FIXTURE_CONTROL="$(openssl rand -hex 32)" SENTINEL_FIXTURE_SECRET="$(openssl rand -hex 32)"
dc() { docker compose -p "$project" -f "$here/compose.sentinel-fixture.yaml" "$@"; }
cleanup() { dc down --volumes --timeout 5 >/dev/null; }
trap cleanup EXIT
dc up -d --pull never --wait --wait-timeout 120
dc exec -T qa python - "$mode" <<'PY' > "$out/health.json"
import json, sys, urllib.request as u
h = json.load(u.urlopen("http://127.0.0.1:8203/health", timeout=4))
fixture = sys.argv[1] == "fixture"
if h.get("demo", {}).get("enabled") is not fixture or h.get("enforcement_probe", {}).get("enabled") is not (not fixture):
    raise SystemExit("Target presentation does not match the selected plan")
if not fixture and h.get("connected") is not False:
    raise SystemExit("Enforcement negative control must have no CrowdSec source")
print(json.dumps(h, sort_keys=True))
PY
# A separate read-only release smoke. This is outside the browser plan and its outcome.
dc exec -T sentinel python - <<'PY' > "$out/api-smoke.json"
import hashlib, json, os, pathlib, urllib.error, urllib.request as u

base = "http://127.0.0.1:8203"
path = base + "/api/v1/info"
try:
    u.urlopen(path, timeout=5)
except urllib.error.HTTPError as error:
    if error.code != 401:
        raise
else:
    raise SystemExit("Unauthenticated info request accepted")
headers = {"X-Control-Token": os.environ["AGENTIC_OS_CONTROL_TOKEN"]}
info = json.load(u.urlopen(u.Request(path, headers=headers), timeout=8))
if info["mode"]["block_enabled"] or not info["mode"]["dry_run"]:
    raise SystemExit("Unsafe fixture settings")
assets = {}
for name in ("index.html", "workflow.js", "workflow.css"):
    file = pathlib.Path("/app/edge_sentinel/ui") / name
    if not file.exists() and name.startswith("workflow."):
        assets[name] = "unavailable"
        continue
    with u.urlopen(base + "/ui/" + name, timeout=4) as response:
        data = response.read()
        csp = response.headers.get("Content-Security-Policy", "")
        if not data or data != file.read_bytes() or "default-src 'none'" not in csp:
            raise SystemExit(f"Unexpected static asset or CSP: {name}")
        assets[name] = hashlib.sha256(data).hexdigest()
print(json.dumps(dict(anonymous=401, authenticated=200, version=info["version"], mode=info["mode"],
                      runtime_sources=info.get("runtime_sources", "unavailable"), assets=assets), sort_keys=True))
PY
run_id="r$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)"
echo "$run_id" > "$out/run-id"
cli() { dc exec -T qa sh -c 'exec env -i PATH="$PATH" HOME=/tmp TMPDIR=/tmp LANG=C.UTF-8 PLAYWRIGHT_BROWSERS_PATH="$PLAYWRIGHT_BROWSERS_PATH" redevops-qa "$@"' runner "$@"; }
plan="/opt/redevops-qa/share/plans/$plan"
dc exec -T qa cat "$plan" > "$out/plan.json"
cli freeze "$plan" --out /tmp/plan.lock > "$out/freeze.txt"
dc exec -T qa cat /tmp/plan.lock > "$out/plan.lock"
digest="$(awk '/^  plan digest:/{print $3}' "$out/freeze.txt")"
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 1
rc=0
cli run /tmp/plan.lock --out /data/qualification --run-id "$run_id" > "$out/run.txt" 2>&1 || rc=$?
cat "$out/run.txt"
run_rc=$rc
dc logs --no-color sentinel | grep -E '"(GET|POST|PUT|DELETE|PATCH) /' > "$out/requests.txt"
if [[ "$mode" == fixture ]]; then
  [[ "$rc" == 8 ]] || { echo "Expected CORROBORATED (8), got $rc" >&2; exit 1; }
  ! grep -q /enforcement/ "$out/requests.txt" || exit 1
else
  [[ "$rc" == 1 ]] || { echo "Expected a failed assertion, got $rc" >&2; exit 1; }
  grep -Fq 'FAILED (ASSERTION_FAILED)' "$out/run.txt"
  grep -Fq 'frozen 2 = verified 1 + failed 1 + inconclusive 0 + unaccounted 0' "$out/run.txt"
  grep -Fq 'GET /enforcement/203.0.113.7 HTTP/1.1" 503' "$out/requests.txt"
fi
if grep -vE '"GET /(readyz|health|api/v1/info|ui/(index\.html|workflow\.(js|css))|enforcement/203\.0\.113\.7) HTTP/' "$out/requests.txt"; then exit 1; fi
cli pack "/data/qualification/$run_id" > "$out/evidence.tar"
# Verify in a fresh, disconnected container. Pipe bytes over stdin, avoiding host bind mounts or world-readable evidence.
verify() {
  docker run -i --rm --network none --pull never --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp:rw,size=128m,mode=1777 "$QA_FIXTURE_IMAGE" sh -c \
    'cat >/tmp/evidence.tar && redevops-qa verify /tmp/evidence.tar --plan-digest "$1" --require-plan-digest' verifier "$1"
}
rc=0
verify "$digest" < "$out/evidence.tar" >"$out/verification.txt" 2>&1 || rc=$?
cat "$out/verification.txt"
[[ "$rc" == "$run_rc" ]] && grep -q ACCEPTED "$out/verification.txt" || exit 1
if [[ "$mode" == fixture ]]; then grep -q CORROBORATED "$out/verification.txt"; fi
rc=0
verify "sha256:$(printf '%064d' 0)" < "$out/evidence.tar" >"$out/wrong-digest.txt" 2>&1 || rc=$?
grep -Fq PLAN_DIGEST_MISMATCH "$out/wrong-digest.txt"
[[ "$rc" == 5 ]] || { echo "Expected rejection of mismatched digest, got $rc" >&2; exit 1; }
