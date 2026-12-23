#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Wazuh ruleset: load and regression test on a manager
# -----------------------------------------------------------------------------
#  Usage:  tests/manager-test.sh [--keep]
#
#  Starts a throwaway Wazuh manager in Docker, installs this ruleset on it
#  with the repository's own tools/declare-lists.sh and deploy.sh, and checks:
#
#    1. the manager's configuration test passes with no warning lines and no
#       dropped rules or lists (deploy.sh runs wazuh-analysisd -t and refuses
#       a ruleset the manager would reject or load only in part);
#    2. no rule ID duplicates another, here or in Wazuh's own ruleset, which
#       the manager would drop without an error (tools/check-duplicates.py
#       with the stock rules taken from the manager);
#    3. the manager restarts with the ruleset;
#    4. sample records raise the rules they should, through the manager's own
#       logtest (tools/test-zeek-rules.py with tests/zeek-samples.jsonl,
#       tests/pulse-decoy-samples.jsonl, tests/cisco-asa-samples.jsonl,
#       tests/iis-aspnet-samples.jsonl and tests/haproxy-samples.jsonl).
#
#  Needs Docker and python3. WAZUH_VERSION selects the manager (default
#  4.14.11, the version the production cluster runs). --keep leaves the
#  manager container running for inspection.
# =============================================================================
set -Eeuo pipefail
export LC_ALL=C

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
WAZUH_VERSION="${WAZUH_VERSION:-4.14.11}"
MANAGER="ukcd-ruleset-test"
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

log() { printf '%s [manager-test] %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

WORK="$(mktemp -d)"
cleanup() {
    rm -rf "${WORK}"
    (( KEEP )) || docker rm -f "${MANAGER}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log "starting a Wazuh manager ${WAZUH_VERSION}"
docker rm -f "${MANAGER}" >/dev/null 2>&1 || true
docker run -d --name "${MANAGER}" "wazuh/wazuh-manager:${WAZUH_VERSION}" >/dev/null
# The status is captured before it is matched: a pipeline into grep -q can
# fail under pipefail when grep stops reading before wazuh-control has
# finished writing.
analysisd_running() {
    local status
    status="$(docker exec "${MANAGER}" /var/ossec/bin/wazuh-control status 2>/dev/null || true)"
    [[ "${status}" == *"wazuh-analysisd is running"* ]]
}
for _ in $(seq 1 180); do
    analysisd_running && break
    sleep 2
done
analysisd_running || fail "the manager did not start"

log "installing the ruleset with declare-lists.sh and deploy.sh"
tar -C "${ROOT}" --exclude=.git -cf - . | docker exec -i "${MANAGER}" sh -c 'mkdir -p /root/src/wazuh && tar -C /root/src/wazuh -xf -'
if ! docker exec -i "${MANAGER}" bash -s > "${WORK}/deploy.log" 2>&1 <<'EOS'
set -euo pipefail
repo=/root/src/wazuh
# The manager image lacks flock; the scripts only use it as a lock.
command -v flock >/dev/null || { printf '#!/bin/sh\nexit 0\n' > /usr/bin/flock; chmod 0755 /usr/bin/flock; }
mkdir -p /run/lock
# Test hosts may not allow Wazuh's default descriptor limits.
printf 'analysisd.rlimit_nofile=16384\nremoted.rlimit_nofile=16384\nwazuh_db.rlimit_nofile=16384\n' >> /var/ossec/etc/local_internal_options.conf
"${repo}/tools/declare-lists.sh" --no-restart lists seed-lists
"${repo}/deploy.sh" --no-restart --allow-dirty
EOS
then
    tail -n 40 "${WORK}/deploy.log" >&2
    fail "the manager rejected the ruleset (output above)"
fi
passed="$(grep -o 'configuration test passed ([0-9]* warning lines' "${WORK}/deploy.log" | tail -n 1 || true)"
[[ -n "${passed}" ]] || { tail -n 20 "${WORK}/deploy.log" >&2; fail "deploy.sh did not report the configuration test"; }
if [[ "${passed}" != *"(0 warning lines" ]]; then
    docker exec "${MANAGER}" /var/ossec/bin/wazuh-analysisd -t 2>&1 | grep WARNING | head -n 20 >&2 || true
    fail "the configuration test reported warnings: ${passed})"
fi
log "PASS configuration test: no warnings, no dropped rules or lists"

log "checking rule IDs against Wazuh's own ruleset"
docker cp -q "${MANAGER}:/var/ossec/ruleset/rules" "${WORK}/stock"
python3 "${ROOT}/tools/check-duplicates.py" --stock "${WORK}/stock" "${ROOT}" > "${WORK}/duplicates.log" 2>&1 ||
    { tail -n 30 "${WORK}/duplicates.log" >&2; fail "duplicate rules, decoders or list keys (output above)"; }
log "PASS $(tail -n 1 "${WORK}/duplicates.log")"

log "restarting the manager with the ruleset"
docker exec "${MANAGER}" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
ready=0
for _ in $(seq 1 60); do
    if docker exec "${MANAGER}" sh -c '/var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-analysisd is running" && test -S /var/ossec/queue/sockets/logtest'; then
        ready=1; break
    fi
    sleep 5
done
(( ready )) || { docker exec "${MANAGER}" tail -n 20 /var/ossec/logs/ossec.log >&2 || true; fail "the manager did not restart with the ruleset"; }
log "PASS the manager runs with the ruleset"

log "replaying sample records through logtest"
docker exec "${MANAGER}" /var/ossec/framework/python/bin/python3 /root/src/wazuh/tools/test-zeek-rules.py \
    /root/src/wazuh/tests/zeek-samples.jsonl > "${WORK}/samples.log" 2>&1 ||
    { grep -v '^ok ' "${WORK}/samples.log" | tail -n 40 >&2; fail "sample records did not raise the expected rules (output above)"; }
log "PASS $(tail -n 1 "${WORK}/samples.log")"

log "replaying Pulse Decoy sample records through logtest"
docker exec "${MANAGER}" /var/ossec/framework/python/bin/python3 /root/src/wazuh/tools/test-zeek-rules.py \
    /root/src/wazuh/tests/pulse-decoy-samples.jsonl > "${WORK}/decoy-samples.log" 2>&1 ||
    { grep -v '^ok ' "${WORK}/decoy-samples.log" | tail -n 40 >&2; fail "Pulse Decoy samples did not raise the expected rules (output above)"; }
log "PASS $(tail -n 1 "${WORK}/decoy-samples.log")"

log "replaying Cisco ASA and FTD sample records through logtest"
docker exec "${MANAGER}" /var/ossec/framework/python/bin/python3 /root/src/wazuh/tools/test-zeek-rules.py \
    /root/src/wazuh/tests/cisco-asa-samples.jsonl > "${WORK}/cisco-asa-samples.log" 2>&1 ||
    { grep -v '^ok ' "${WORK}/cisco-asa-samples.log" | tail -n 40 >&2; fail "Cisco ASA samples did not raise the expected rules (output above)"; }
log "PASS $(tail -n 1 "${WORK}/cisco-asa-samples.log")"

log "replaying IIS and ASP.NET sample records through logtest"
docker exec "${MANAGER}" /var/ossec/framework/python/bin/python3 /root/src/wazuh/tools/test-zeek-rules.py \
    /root/src/wazuh/tests/iis-aspnet-samples.jsonl > "${WORK}/iis-aspnet-samples.log" 2>&1 ||
    { grep -v '^ok ' "${WORK}/iis-aspnet-samples.log" | tail -n 40 >&2; fail "IIS and ASP.NET samples did not raise the expected rules (output above)"; }
log "PASS $(tail -n 1 "${WORK}/iis-aspnet-samples.log")"

log "replaying HAProxy sample records through logtest"
docker exec "${MANAGER}" /var/ossec/framework/python/bin/python3 /root/src/wazuh/tools/test-zeek-rules.py \
    /root/src/wazuh/tests/haproxy-samples.jsonl > "${WORK}/haproxy-samples.log" 2>&1 ||
    { grep -v '^ok ' "${WORK}/haproxy-samples.log" | tail -n 40 >&2; fail "HAProxy samples did not raise the expected rules (output above)"; }
log "PASS $(tail -n 1 "${WORK}/haproxy-samples.log")"

log "all checks passed"
