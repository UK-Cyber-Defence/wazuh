#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - declare CDB lists in ossec.conf
# -----------------------------------------------------------------------------
#  Repository : UK-Cyber-Defence/wazuh (public ruleset)
#  Purpose    : Add a <list> declaration to the <ruleset> block of ossec.conf
#               for each list file named, if it is not declared already, test
#               the result with wazuh-analysisd -t, and restart the manager.
#               ossec.conf is restored automatically if the test fails.
#
#  Usage      : sudo ./tools/declare-lists.sh [--dry-run] [--no-restart] PATH...
#               PATH is a list file or folder under lists/ or seed-lists/ in
#               this repository, for example
#                   sudo ./wazuh/tools/declare-lists.sh lists/hive seed-lists
#
#  Run on EVERY node that analyses events: the cluster master, each worker
#  and any standalone manager. The cluster copies etc/lists from the master to
#  the workers but never copies ossec.conf, and a rule whose list is not
#  declared is dropped with only a warning. Declaring a list before its file
#  arrives is harmless, so workers can be done before or after deploy.sh.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 027
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

readonly OSSEC_DIR="/var/ossec"
readonly OSSEC_CONF="${OSSEC_DIR}/etc/ossec.conf"
readonly ANALYSISD="${OSSEC_DIR}/bin/wazuh-analysisd"
readonly BACKUP_DIR="${OSSEC_DIR}/backup/ruleset-deploy"
readonly LOCK_FILE="/run/lock/wazuh-ruleset-deploy.lock"
readonly LOG_FILE="/var/log/wazuh-ruleset-deploy.log"
readonly SERVICE="wazuh-manager"
SRC_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly SRC_DIR

DRY_RUN=0
RESTART=1
WORK_DIR=""
BACKUP_FILE=""

log() { printf '%s [declare-lists] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" | tee -a "${LOG_FILE}" >&2; }
die() { log "ERROR: $*"; exit 1; }
cleanup() { [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]] && rm -rf -- "${WORK_DIR}"; return 0; }

usage() {
    sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^#  \{0,1\}//'
    exit "${1:-0}"
}

# ------------------------------------------------------------------ args ----
TARGETS=()
while (( $# )); do
    case "$1" in
        --dry-run)    DRY_RUN=1 ;;
        --no-restart) RESTART=0 ;;
        -h|--help)    usage 0 ;;
        -*)           printf 'unknown option: %s\n' "$1" >&2; usage 2 ;;
        *)            TARGETS+=("$1") ;;
    esac
    shift
done
(( ${#TARGETS[@]} )) || usage 2

# ------------------------------------------------------------- pre-flight ----
(( EUID == 0 )) || { printf 'Run as root (sudo %s)\n' "$0" >&2; exit 1; }
install -d -m 0750 -o root -g root "$(dirname "${LOG_FILE}")"
touch "${LOG_FILE}" && chmod 0640 "${LOG_FILE}"
[[ -x "${ANALYSISD}" ]] || die "Wazuh manager not found at ${OSSEC_DIR}"
[[ -f "${OSSEC_CONF}" && ! -L "${OSSEC_CONF}" ]] || die "${OSSEC_CONF} missing or a symlink"
grep -q '</ruleset>' "${OSSEC_CONF}" || die "no <ruleset> block in ${OSSEC_CONF}"

trap cleanup EXIT
exec 9> "${LOCK_FILE}"
flock -n 9 || die "a ruleset deployment is running - try again when it has finished"
WORK_DIR="$(mktemp -d)"

# Resolve each target to manager paths (etc/lists/...), refusing anything
# outside lists/, symlinks, special files and unsafe names.
WANTED="${WORK_DIR}/wanted"
: > "${WANTED}"
for t in "${TARGETS[@]}"; do
    t="${t#./}"; t="${t%/}"
    [[ "${t}" =~ ^(seed-)?lists(/[A-Za-z0-9._-]+)*$ && "${t}" != *..* ]] || die "not a path under lists/ or seed-lists/: ${t}"
    src="${SRC_DIR}/${t}"
    [[ -e "${src}" ]] || die "no such list file or folder in the repository: ${t}"
    if find "${src}" \( -type l -o \( ! -type f ! -type d \) \) -print -quit | grep -q .; then
        die "${t} contains symlinks or special files - refusing"
    fi
    while IFS= read -r -d '' f; do
        rel="${f#"${SRC_DIR}/"}"
        rel="${rel#seed-}"      # seed-lists/x is installed as etc/lists/x
        [[ "${rel}" =~ ^lists/[A-Za-z0-9._/-]+$ && "${rel}" != *.cdb ]] || continue
        printf 'etc/%s\n' "${rel}" >> "${WANTED}"
    done < <(find "${src}" -type f -print0)
done
sort -u -o "${WANTED}" "${WANTED}"
[[ -s "${WANTED}" ]] || die "no list files found in: ${TARGETS[*]}"

# Lists already declared anywhere in ossec.conf.
DECLARED="${WORK_DIR}/declared"
sed -n 's#^[[:space:]]*<list>[[:space:]]*\([^<[:space:]]*\)[[:space:]]*</list>.*#\1#p' "${OSSEC_CONF}" | sort -u > "${DECLARED}"
MISSING="${WORK_DIR}/missing"
comm -23 "${WANTED}" "${DECLARED}" > "${MISSING}"

if [[ ! -s "${MISSING}" ]]; then
    log "all $(wc -l < "${WANTED}") list(s) already declared in ossec.conf - nothing to do"
    exit 0
fi
while IFS= read -r l; do log "declare ${l}"; done < "${MISSING}"
if (( DRY_RUN )); then log "dry-run complete - nothing was changed"; exit 0; fi

# --------------------------------------------------------------- change ----
install -d -m 0700 -o root -g root "${BACKUP_DIR}"
BACKUP_FILE="${BACKUP_DIR}/$(date -u '+%Y%m%dT%H%M%SZ')-ossec.conf-$$"
cp -p -- "${OSSEC_CONF}" "${BACKUP_FILE}"
chmod 0600 "${BACKUP_FILE}"
log "ossec.conf backed up to ${BACKUP_FILE}"

restore() {
    log "restoring ossec.conf from ${BACKUP_FILE}"
    cat -- "${BACKUP_FILE}" > "${OSSEC_CONF}"
}
trap 'log "failed at line ${LINENO}"; restore; exit 2' ERR

# Insert the new lines before the first </ruleset>, indented like the
# existing <list> lines (four spaces if there are none).
NEW_CONF="${WORK_DIR}/ossec.conf"
indent="$(sed -n 's#^\([[:space:]]*\)<list>.*#\1#p' "${OSSEC_CONF}" | head -n 1)"
[[ -n "${indent}" ]] || indent="    "
awk -v missing="${MISSING}" -v ind="${indent}" '
    !done && /^[[:space:]]*<\/ruleset>/ {
        while ((getline l < missing) > 0) print ind "<list>" l "</list>"
        done = 1
    }
    { print }
' "${OSSEC_CONF}" > "${NEW_CONF}"
[[ "$(grep -c '<list>' "${NEW_CONF}")" -eq "$(( $(grep -c '<list>' "${OSSEC_CONF}") + $(wc -l < "${MISSING}") ))" ]] ||
    die "unexpected result building ossec.conf - nothing was changed"
# Write in place so ownership, mode and any ACLs on ossec.conf are kept.
cat -- "${NEW_CONF}" > "${OSSEC_CONF}"

out="${WORK_DIR}/analysisd-test.log"
rc=0
"${ANALYSISD}" -t > "${out}" 2>&1 || rc=$?
if (( rc != 0 )) || grep -Eq 'ERROR|CRITICAL' "${out}"; then
    grep -E 'ERROR|CRITICAL' "${out}" | head -n 25 | while IFS= read -r l; do log "  ${l}"; done
    restore
    die "configuration test failed - ossec.conf restored, manager not restarted"
fi
# A list declared here but not yet on this manager is expected before the
# first deployment: deploy.sh installs it on the master and the cluster copies
# it to the workers. Say so, and report any other list problem as a warning.
notyet=0
: > "${WORK_DIR}/notyet"
while IFS= read -r l; do
    f="$(sed -n -e "s#.*(1103): Could not open file '\([^']*\)'.*#\1#p" \
               -e "s#.*(7616): List '\([^']*\)' could not be loaded.*#\1#p" <<< "${l}")"
    if [[ -n "${f}" ]] && grep -qxF -- "${f}" "${WANTED}" && [[ ! -e "${OSSEC_DIR}/${f}" ]]; then
        grep -qxF -- "${f}" "${WORK_DIR}/notyet" || {
            log "  ${f} is declared but not on this manager yet - deploy.sh installs it"
            printf '%s\n' "${f}" >> "${WORK_DIR}/notyet"
        }
        notyet=1
    else
        log "  warning: ${l#*WARNING: }"
    fi
done < <(grep -E '\(7616\)|\(1103\)' "${out}" || true)
log "configuration test passed"
trap - ERR

if (( RESTART )); then
    log "restarting ${SERVICE}"
    systemctl restart "${SERVICE}"
    for _ in $(seq 1 30); do
        if systemctl is-active --quiet "${SERVICE}"; then log "${SERVICE} is active"; exit 0; fi
        sleep 2
    done
    log "${SERVICE} did not come back after restart"
    restore
    systemctl restart "${SERVICE}" || log "CRITICAL: ${SERVICE} failed to restart after restore - investigate now"
    exit 3
else
    if (( notyet )); then
        log "restart skipped (--no-restart); run deploy.sh on the master next, which installs the lists and restarts ${SERVICE}"
    else
        log "restart skipped (--no-restart); restart ${SERVICE} to load the lists"
    fi
fi
