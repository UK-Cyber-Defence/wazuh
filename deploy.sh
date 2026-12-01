#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Wazuh ruleset deployment
# -----------------------------------------------------------------------------
#  Repository : UK-Cyber-Defence/wazuh (public ruleset)
#  Purpose    : Install rules/, decoders/ and lists/ from this clone onto a
#               Wazuh manager, validate the result with wazuh-analysisd -t,
#               restart the manager, and roll back automatically on failure.
#
#  Usage      : sudo ./deploy.sh [--dry-run] [--no-restart] [--allow-dirty]
#
#  Run on the cluster MASTER node only. The master replicates etc/rules,
#  etc/decoders and etc/lists to the worker nodes.
#
#  Deploying with the private client rules as well (recommended order):
#      sudo ./wazuh/deploy.sh --no-restart
#      sudo ./wazuh-private/deploy.sh
#
#  Lists in seed-lists/ (allowlists and feed-filled lists that each
#  environment maintains on the manager) are installed only if the file does
#  not exist yet. They are never overwritten or removed.
#
#  Every list the rules use must be declared in ossec.conf on every node
#  first (tools/declare-lists.sh). The script checks this before changing
#  anything and stops with the command to run if a declaration is missing.
#
#  Files this script installs are recorded in a manifest. On the next run,
#  any file it installed previously that is no longer in the repository is
#  removed from the manager. Files it did not install are never touched,
#  except those listed in retired.txt (files superseded by this repository).
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 027
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

# ----------------------------------------------------------------- settings --
readonly REPO_ID="wazuh"
readonly COMPONENTS=(rules decoders lists)
readonly REQUIRED_FILES=()        # files that must already be on the manager

readonly OSSEC_DIR="/var/ossec"
readonly ANALYSISD="${OSSEC_DIR}/bin/wazuh-analysisd"
readonly OSSEC_CONF="${OSSEC_DIR}/etc/ossec.conf"
readonly STATE_DIR="${OSSEC_DIR}/etc/.ruleset-deploy"
readonly MANIFEST="${STATE_DIR}/${REPO_ID}.manifest"
readonly BACKUP_DIR="${OSSEC_DIR}/backup/ruleset-deploy"
readonly LOCK_FILE="/run/lock/wazuh-ruleset-deploy.lock"
readonly LOG_FILE="/var/log/wazuh-ruleset-deploy.log"
readonly SERVICE="wazuh-manager"
readonly KEEP_BACKUPS=20

SRC_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)"
readonly SRC_DIR

DRY_RUN=0; RESTART=1; ALLOW_DIRTY=0
BACKUP_FILE=""; PRE_LIST=""; WORK_DIR=""; CHANGED=0

# ------------------------------------------------------------------ helpers --
ts()   { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
log()  { printf '%s [%s] %s\n' "$(ts)" "${REPO_ID}" "$*" | tee -a "${LOG_FILE}" >&2; }
die()  { log "ERROR: $*"; exit 1; }
run()  { if (( DRY_RUN )); then log "dry-run: $*"; else "$@"; fi; }

usage() {
    sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

cleanup() {
    local rc=$?
    [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]] && rm -rf -- "${WORK_DIR}"
    exit "${rc}"
}

on_error() {
    local rc=$? line=$1
    log "ERROR: command failed at line ${line} (exit ${rc})"
    if (( CHANGED )) && [[ -n "${BACKUP_FILE}" ]]; then rollback; fi
    exit "${rc}"
}

# ----------------------------------------------------------------- arguments --
while (( $# )); do
    case "$1" in
        -n|--dry-run)    DRY_RUN=1 ;;
        --no-restart)    RESTART=0 ;;
        --allow-dirty)   ALLOW_DIRTY=1 ;;
        -h|--help)       usage 0 ;;
        *)               printf 'Unknown option: %s\n' "$1" >&2; usage 2 ;;
    esac
    shift
done

# ------------------------------------------------------------- pre-flight ----
preflight() {
    (( EUID == 0 )) || { printf 'Run as root (sudo %s)\n' "$0" >&2; exit 1; }
    install -d -m 0750 -o root -g root "$(dirname "${LOG_FILE}")"
    touch "${LOG_FILE}" && chmod 0640 "${LOG_FILE}"

    [[ -x "${ANALYSISD}" ]] || die "Wazuh manager not found at ${OSSEC_DIR}"
    getent group wazuh >/dev/null || die "group 'wazuh' does not exist"

    # Refuse to run on a cluster worker: the master would overwrite the files.
    if awk '/<cluster>/,/<\/cluster>/' "${OSSEC_CONF}" | grep -q '<disabled>no</disabled>' &&
       awk '/<cluster>/,/<\/cluster>/' "${OSSEC_CONF}" | grep -q '<node_type>worker</node_type>'; then
        die "this node is a cluster worker - deploy on the master node"
    fi

    local f
    for f in "${REQUIRED_FILES[@]}"; do
        [[ -f "${OSSEC_DIR}/etc/${f}" ]] || die "required file missing on manager: etc/${f} (deploy the public ruleset first)"
    done

    if command -v git >/dev/null && git -c safe.directory="${SRC_DIR}" -C "${SRC_DIR}" rev-parse --git-dir >/dev/null 2>&1; then
        local head dirty
        head="$(git -c safe.directory="${SRC_DIR}" -C "${SRC_DIR}" rev-parse --short HEAD 2>/dev/null || echo 'none')"
        dirty="$(git -c safe.directory="${SRC_DIR}" -C "${SRC_DIR}" status --porcelain --untracked-files=no)"
        if [[ -n "${dirty}" ]] && (( ! ALLOW_DIRTY )); then
            die "working tree has uncommitted changes - commit them or use --allow-dirty"
        fi
        log "source ${SRC_DIR} at commit ${head}${dirty:+ (with local changes)}"
    else
        log "source ${SRC_DIR} (not a git clone)"
    fi
}

# Every file to install must be a regular file with a safe name, inside the
# clone. Symlinks, devices and path tricks are rejected outright.
validate_sources() {
    local comp f rel bad=0
    for comp in "${COMPONENTS[@]}" seed-lists; do
        [[ -d "${SRC_DIR}/${comp}" ]] || continue
        if find "${SRC_DIR}/${comp}" \( -type l -o \( ! -type f ! -type d \) \) -print -quit | grep -q .; then
            die "${comp}/ contains symlinks or special files - refusing to deploy"
        fi
        while IFS= read -r -d '' f; do
            rel="${f#"${SRC_DIR}/"}"
            if [[ ! "${rel}" =~ ^[A-Za-z0-9._/-]+$ || "${rel}" == *..* ]]; then
                log "unsafe file name: ${rel}"; bad=1
            fi
            if [[ "${comp}" != lists && "${comp}" != seed-lists && "${rel}" != *.xml ]]; then
                log "non-XML file in ${comp}/: ${rel}"; bad=1
            fi
        done < <(find "${SRC_DIR}/${comp}" -type f -print0)
    done
    (( bad == 0 )) || die "source validation failed"
}

# --------------------------------------------------------- backup / restore --
backup() {
    BACKUP_FILE="${BACKUP_DIR}/$(date -u '+%Y%m%dT%H%M%SZ')-${REPO_ID}-$$.tar.gz"
    PRE_LIST="${WORK_DIR}/pre.list"
    ( cd "${OSSEC_DIR}" && find etc/rules etc/decoders etc/lists -type f 2>/dev/null | sort ) > "${PRE_LIST}"
    if (( DRY_RUN )); then log "dry-run: would back up to ${BACKUP_FILE}"; return; fi
    install -d -m 0700 -o root -g root "${BACKUP_DIR}"
    tar -C "${OSSEC_DIR}" --numeric-owner -cpzf "${BACKUP_FILE}" etc/rules etc/decoders etc/lists
    chmod 0600 "${BACKUP_FILE}"
    log "backup written to ${BACKUP_FILE}"
    # Keep the most recent backups only.
    find "${BACKUP_DIR}" -maxdepth 1 -type f -name '*.tar.gz' -printf '%T@ %p\n' |
        sort -rn | awk -v k="${KEEP_BACKUPS}" 'NR > k { sub(/^[^ ]+ /, ""); print }' |
        while IFS= read -r old; do rm -f -- "${old}"; done
}

rollback() {
    trap - ERR
    log "rolling back from ${BACKUP_FILE}"
    local now f
    now="${WORK_DIR}/now.list"
    ( cd "${OSSEC_DIR}" && find etc/rules etc/decoders etc/lists -type f 2>/dev/null | sort ) > "${now}"
    # Remove files that did not exist before this run, then restore the rest.
    comm -13 "${PRE_LIST}" "${now}" | while IFS= read -r f; do rm -f -- "${OSSEC_DIR:?}/${f}"; done
    tar -C "${OSSEC_DIR}" --numeric-owner -xpzf "${BACKUP_FILE}"
    if [[ -f "${WORK_DIR}/manifest.prev" ]]; then
        install -m 0640 -o root -g root "${WORK_DIR}/manifest.prev" "${MANIFEST}"
    fi
    if (( RESTART )) && ! systemctl restart "${SERVICE}"; then
        log "CRITICAL: ${SERVICE} failed to restart after rollback - investigate now"
        exit 3
    fi
    log "rollback complete; the manager is back on its previous ruleset"
}

# ---------------------------------------------------------------- install ----
install_file() {   # $1 = source file, $2 = destination (relative to OSSEC_DIR)
    local src=$1 dst="${OSSEC_DIR}/$2" tmp
    if [[ -f "${dst}" ]] && cmp -s -- "${src}" "${dst}"; then return 0; fi
    log "install $2"
    (( DRY_RUN )) && return 0
    [[ -d "$(dirname "${dst}")" ]] || install -d -m 0770 -o wazuh -g wazuh "$(dirname "${dst}")"
    tmp="$(mktemp --tmpdir="$(dirname "${dst}")" .deploy.XXXXXX)"
    cat -- "${src}" > "${tmp}"
    chown wazuh:wazuh "${tmp}"
    chmod 0660 "${tmp}"
    mv -f -- "${tmp}" "${dst}"
    CHANGED=1
}

remove_file() {   # $1 = path relative to OSSEC_DIR
    local rel=$1
    [[ "${rel}" =~ ^etc/(rules|decoders|lists)/[A-Za-z0-9._/-]+$ && "${rel}" != *..* ]] ||
        { log "skipping unsafe removal path: ${rel}"; return 0; }
    [[ -f "${OSSEC_DIR}/${rel}" ]] || return 0
    if [[ "${rel}" == etc/lists/* ]] &&
       grep -Eq "<list>[[:space:]]*${rel%.cdb}[[:space:]]*</list>" "${OSSEC_CONF}"; then
        log "WARNING: keeping ${rel} - ossec.conf still declares ${rel%.cdb}; remove the declaration first"
        return 0
    fi
    log "remove ${rel}"
    (( DRY_RUN )) && return 0
    rm -f -- "${OSSEC_DIR:?}/${rel}"
    CHANGED=1
}

deploy() {
    local comp f rel new="${WORK_DIR}/manifest.new"
    : > "${new}"
    for comp in "${COMPONENTS[@]}"; do
        [[ -d "${SRC_DIR}/${comp}" ]] || continue
        while IFS= read -r -d '' f; do
            rel="etc/${f#"${SRC_DIR}/"}"
            install_file "${f}" "${rel}"
            printf '%s\n' "${rel}" >> "${new}"
        done < <(find "${SRC_DIR}/${comp}" -type f -print0 | sort -z)
    done
    sort -u -o "${new}" "${new}"

    # Seed lists: install once, never overwrite (each environment maintains them).
    if [[ -d "${SRC_DIR}/seed-lists" ]]; then
        while IFS= read -r -d '' f; do
            rel="etc/lists/${f#"${SRC_DIR}/seed-lists/"}"
            if [[ -e "${OSSEC_DIR}/${rel}" ]]; then continue; fi
            log "seed ${rel} (first install only - maintain it on the manager)"
            install_file "${f}" "${rel}"
        done < <(find "${SRC_DIR}/seed-lists" -type f ! -name '*.cdb' -print0 | sort -z)
    fi

    # Files this repository installed last time but no longer contains.
    if [[ -f "${MANIFEST}" ]]; then
        cp -p -- "${MANIFEST}" "${WORK_DIR}/manifest.prev"
        while IFS= read -r rel; do remove_file "${rel}"; done < <(comm -23 <(sort -u "${MANIFEST}") "${new}")
    fi
    # Files superseded by this repository (one relative path per line).
    if [[ -f "${SRC_DIR}/retired.txt" ]]; then
        while IFS= read -r rel; do
            grep -qxF -- "${rel}" "${new}" || remove_file "${rel}"
        done < <(grep -Ev '^[[:space:]]*(#|$)' "${SRC_DIR}/retired.txt" || true)
    fi

    if (( ! DRY_RUN )); then
        install -d -m 0750 -o root -g root "${STATE_DIR}"
        install -m 0640 -o root -g root "${new}" "${MANIFEST}"
    fi
}

# --------------------------------------------------------------- validate ----
# Warnings that mean a rule or list was silently dropped: a declared list
# file that cannot be opened (1103), a rule ignored because its list could
# not be loaded (7616), or any other rule or option that "will be ignored".
readonly DROP_PATTERN='\((1103|7616)\)|will be ignored|could not be loaded'

# The drop warnings the manager produces, without timestamps, one per line.
drop_warnings() {   # $1 = output file
    "${ANALYSISD}" -t > "${1}.raw" 2>&1 || true
    grep -E "${DROP_PATTERN}" "${1}.raw" | sed 's/^.*wazuh-analysisd: //' | sort -u > "${1}" || true
}

baseline_ruleset() {
    (( DRY_RUN )) && return 0
    drop_warnings "${WORK_DIR}/drops.before"
    if [[ -s "${WORK_DIR}/drops.before" ]]; then
        log "before deployment the manager already reports $(wc -l < "${WORK_DIR}/drops.before") dropped rule/list warning(s):"
        while IFS= read -r l; do log "  ${l}"; done < "${WORK_DIR}/drops.before"
        if grep -Eq "'etc/lists/[^']*'" "${WORK_DIR}/drops.before"; then
            log "warnings for lists that are not on the manager yet are expected: this deployment installs them"
        fi
    fi
}

validate_ruleset() {
    local out="${WORK_DIR}/analysisd-test.log" rc=0 warns
    log "testing configuration with wazuh-analysisd -t"
    "${ANALYSISD}" -t > "${out}" 2>&1 || rc=$?
    warns="$(grep -c 'WARNING' "${out}" || true)"
    if (( rc != 0 )) || grep -Eq 'ERROR|CRITICAL' "${out}"; then
        grep -E 'ERROR|CRITICAL' "${out}" | head -n 25 | while IFS= read -r l; do log "  ${l}"; done
        return 1
    fi
    # A deployment must not cause any rule or list to be dropped that was
    # loading before it.
    drop_warnings "${WORK_DIR}/drops.after"
    comm -13 "${WORK_DIR}/drops.before" "${WORK_DIR}/drops.after" > "${WORK_DIR}/drops.new"
    if [[ -s "${WORK_DIR}/drops.new" ]]; then
        log "this deployment would cause rules or lists to be dropped:"
        while IFS= read -r l; do log "  ${l}"; done < "${WORK_DIR}/drops.new"
        return 1
    fi
    log "configuration test passed (${warns} warning lines, no new dropped rules or lists)"
}

restart_manager() {
    log "restarting ${SERVICE}"
    systemctl restart "${SERVICE}"
    local _
    for _ in $(seq 1 30); do
        systemctl is-active --quiet "${SERVICE}" && { log "${SERVICE} is active"; return 0; }
        sleep 2
    done
    return 1
}

# Every CDB list the rules use must be declared in ossec.conf before the
# ruleset is installed, or analysisd drops those rules and the deployment is
# rolled back. Check first, so that nothing is changed if one is missing.
check_list_declarations() {
    local referenced="${WORK_DIR}/lists-referenced" declared="${WORK_DIR}/lists-declared"
    local missing="${WORK_DIR}/lists-undeclared" l rel where
    find "${SRC_DIR}/rules" -maxdepth 1 -type f -name '*.xml' -print0 |
        xargs -0 -r sed -e 's/<!--.*-->//g' |
        { grep -o '<list[[:space:]][^>]*>[^<]*</list>' || true; } |
        sed 's#.*>[[:space:]]*\([^<[:space:]]*\)[[:space:]]*</list>$#\1#' | sort -u > "${referenced}"
    sed -n 's#^[[:space:]]*<list>[[:space:]]*\([^<[:space:]]*\)[[:space:]]*</list>.*#\1#p' "${OSSEC_CONF}" |
        sort -u > "${declared}"
    comm -23 "${referenced}" "${declared}" > "${missing}"
    [[ -s "${missing}" ]] || return 0

    while IFS= read -r l; do
        rel="${l#etc/}"
        if [[ -f "${SRC_DIR}/seed-${rel}" ]]; then where="seed-${rel}"
        elif [[ -f "${SRC_DIR}/${rel}" ]]; then where="${rel}"
        else where="not in this repository"; fi
        log "list used by the rules but not declared in ossec.conf: ${l} (${where})"
    done < "${missing}"
    log "declare the lists on EVERY node (master and each worker), then run this script again:"
    log "  sudo ${SRC_DIR}/tools/declare-lists.sh --no-restart lists seed-lists"
    die "undeclared lists - nothing was changed"
}

# ------------------------------------------------------------------- main ----
main() {
    trap cleanup EXIT
    trap 'on_error ${LINENO}' ERR
    preflight
    exec 9> "${LOCK_FILE}"
    flock -n 9 || die "another ruleset deployment is running"
    WORK_DIR="$(mktemp -d)"

    validate_sources
    check_list_declarations
    baseline_ruleset
    backup
    deploy

    if (( DRY_RUN )); then log "dry-run complete - nothing was changed"; return 0; fi
    if (( ! CHANGED )); then log "manager already matches this repository - nothing to do"; return 0; fi

    if ! validate_ruleset; then
        log "validation failed"
        rollback
        exit 2
    fi

    if (( RESTART )); then
        if ! restart_manager; then
            log "${SERVICE} did not come back after restart"
            rollback
            exit 2
        fi
    else
        log "restart skipped (--no-restart); restart ${SERVICE} to load the new ruleset"
    fi
    log "deployment complete"
}

main "$@"
