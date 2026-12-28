#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

APP_NAME="snode"
INSTALL_ROOT="/etc/snode"
BACKUP_DIR="${INSTALL_ROOT}/backups"
INSTALL_META="${INSTALL_ROOT}/install-meta.json"
CONFIG_FILE="${INSTALL_ROOT}/config.yml"
CREDENTIALS_FILE="${INSTALL_ROOT}/credentials.env"
BINARY_PATH="/usr/local/bin/snode"
SERVICE_NAME="snode.service"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
CLI_PATH="/usr/local/bin/sctl"
CLI_LINK_PATH="${CLI_LINK_PATH:-/usr/bin/sctl}"
SERVICE_USER="snode"
INSTALLER_COPY_PATH="${INSTALL_ROOT}/install.sh"
CLI_BINARY_SOURCE=""
ALLOW_INSECURE_DOWNLOAD="${SNODE_ALLOW_INSECURE_DOWNLOAD:-0}"
ALLOW_UNVERIFIED_LOCAL="${SNODE_ALLOW_UNVERIFIED_LOCAL:-0}"
DOWNLOAD_CURL_ARGS=()
DEFAULT_HEALTH_PORT=65530
DEFAULT_KERNEL="singbox"
DEFAULT_MODE="node"
DEFAULT_ACTION="install"
DEFAULT_RELEASE_VERSION="latest"
DEFAULT_LOG_LEVEL="info"
DEFAULT_KERNEL_LOG_LEVEL="warn"
DEFAULT_DOWNLOAD_BASE="https://github.com/ziruiya/xboard-node/releases"
# Pre-rename install layout, recognised only for migration.
LEGACY_INSTALL_ROOT="/etc/xboard-node"
LEGACY_BINARY_PATH="/usr/local/bin/xboard-node"
LEGACY_CLI_PATH="/usr/local/bin/xbctl"
LEGACY_SERVICE_NAME="xboard-node.service"
LEGACY_SERVICE_PATH="/etc/systemd/system/xboard-node.service"
# Effective download base: SNODE_DOWNLOAD_BASE (injectable) wins,
# otherwise the built-in default above. Artifacts and the SHA256SUMS
# manifest are always derived from this same effective base.
#
# TRUST-ANCHOR LIMITATION (F-NO-01-16 / cluster DB-03): the SHA256SUMS
# manifest is served from the same origin as the artifacts it
# describes, so the checksum is NOT an independent trust anchor:
# whoever fully controls the release source can replace an artifact
# and the manifest together and verification still passes. What the
# checksum does protect against -- provided the transport cannot be
# downgraded -- is in-flight tampering and partial compromise. The
# mitigation implemented here is transport hardening: the base must be
# https, and an http:// override is refused unless the operator
# explicitly opts in (SNODE_ALLOW_INSECURE_DOWNLOAD=1 /
# --allow-insecure-download).
effective_download_base() {
    printf '%s' "${SNODE_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}"
}

# validate_download_base enforces the https-only rule for the download
# base and prepares DOWNLOAD_CURL_ARGS (curl https-only protocol and
# redirect pinning). Exits 1 on a rejected base.
validate_download_base() {
    local base authority
    base=$(effective_download_base)
    DOWNLOAD_CURL_ARGS=()
    if [[ "$base" =~ [[:space:]] ]]; then
        log_error "SNODE_DOWNLOAD_BASE must not contain whitespace: '${base}'"
        exit 1
    fi
    case "$base" in
        https://*|http://*)
            ;;
        *)
            log_error "SNODE_DOWNLOAD_BASE must be an https:// URL (got '${base}'); http:// requires SNODE_ALLOW_INSECURE_DOWNLOAD=1 / --allow-insecure-download"
            exit 1
            ;;
    esac
    # Authority = the segment between "://" and the first '/', '?' or
    # '#'. Embedded credentials (userinfo, "user[:pass]@host") are
    # rejected outright -- same rule as xbctl validateDownloadBase
    # (F-NO-01-16 / DB-03 rework): credentials in the base would be
    # printed in logs and handed to curl as part of the URL.
    authority="${base#*://}"
    authority="${authority%%/*}"
    authority="${authority%%\?*}"
    authority="${authority%%\#*}"
    if [[ "$authority" == *"@"* ]]; then
        log_error "SNODE_DOWNLOAD_BASE must not contain userinfo (embedded credentials): '${base}'"
        exit 1
    fi
    if [ -z "$authority" ] || [[ "$authority" == :* ]]; then
        log_error "SNODE_DOWNLOAD_BASE has no host: '${base}'"
        exit 1
    fi
    case "$base" in
        https://*)
            DOWNLOAD_CURL_ARGS=(--proto '=https' --proto-redir '=https')
            ;;
        http://*)
            if [ "$ALLOW_INSECURE_DOWNLOAD" != "1" ]; then
                log_error "SNODE_DOWNLOAD_BASE uses plaintext http://; refusing unauthenticated download source '${base}' (set SNODE_ALLOW_INSECURE_DOWNLOAD=1 or pass --allow-insecure-download to override)"
                exit 1
            fi
            log_warn "INSECURE download base '${base}' accepted via explicit opt-in: artifacts and checksums travel over unauthenticated plaintext HTTP"
            ;;
    esac
}

ACTION="${DEFAULT_ACTION}"
MODE=""
PANEL_URL=""
# Token seed (F-P-24-11): XBOARD_NODE_TOKEN -- the env channel the
# panel machine install command issues -- wins; SNODE_TOKEN is the
# legacy env fallback; --token argv stays available (deprecated).
TOKEN="${XBOARD_NODE_TOKEN:-${SNODE_TOKEN:-}}"
NODE_ID=""
NODE_TYPE=""
MACHINE_ID=""
KERNEL_TYPE="${DEFAULT_KERNEL}"
RELEASE_VERSION="${DEFAULT_RELEASE_VERSION}"
HEALTH_PORT="${DEFAULT_HEALTH_PORT}"
HEALTH_ENABLED=1
RUNTIME_GOMEMLIMIT=""
RUNTIME_GOGC=""
BINARY_SOURCE=""
CLI_BINARY_SOURCE=""
FORCE_RECONFIGURE=0
HEALTH_PORT_EXPLICIT=0
CHECKSUMS_URL=""
PURGE=0
YES=0
ARCH=""
OS=""
DOWNLOAD_URL=""
CURRENT_STATE="fresh"
TMP_DIR=""
BACKUP_PATH=""
BACKUP_DIGEST=""
BACKUP_KEEP=5
BACKUP_STOPPED=0
SERVICE_EXISTED=0
LEGACY_SERVICE_EXISTED=0
LEGACY_SERVICE_ACTIVE=0
CLEANUP_DONE=0

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo -e "${CYAN}[STEP]${NC} ${BOLD}$1${NC}"; }

cleanup_tmp() {
    if [ "$CLEANUP_DONE" -eq 1 ]; then
        return
    fi
    CLEANUP_DONE=1
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

load_health_port_from_config() {
    local cfg_path="$1"
    if [ ! -f "$cfg_path" ]; then
        return
    fi
    local parsed
    if [ -x "$CLI_PATH" ]; then
        parsed=$("$CLI_PATH" config health-port --config "$cfg_path" 2>/dev/null)
    else
        parsed=$(grep -m1 'health_port:' "$cfg_path" 2>/dev/null | sed 's/.*health_port:[[:space:]]*//' | tr -cd '0-9')
    fi
    if [ -n "$parsed" ] && [ "$parsed" -ge 0 ] && [ "$parsed" -le 65535 ] 2>/dev/null; then
        HEALTH_PORT="$parsed"
        if [ "$HEALTH_PORT" -eq 0 ]; then
            HEALTH_ENABLED=0
        else
            HEALTH_ENABLED=1
        fi
    fi
}

# manifest_has <path-relative-to-/>: succeeds when the exact path is
# listed in the backup manifest (NUL-delimited). Used by rollback to
# prove a live file did NOT exist before this install attempt.
manifest_has() {
    local want="$1" entry
    while IFS= read -r -d '' entry; do
        if [ "$entry" = "$want" ]; then
            return 0
        fi
    done < "$BACKUP_PATH/manifest"
    return 1
}

# load_snapshot_meta reads the snapshot-meta file written by
# backup_existing_state (covered by the snapshot digest) and restores
# the recorded pre-install layout state. Snapshots taken before this
# metadata existed simply leave the legacy flags at 0.
load_snapshot_meta() {
    local meta="$BACKUP_PATH/snapshot-meta" key value
    LEGACY_SERVICE_EXISTED=0
    LEGACY_SERVICE_ACTIVE=0
    if [ ! -f "$meta" ]; then
        return 0
    fi
    while IFS='=' read -r key value; do
        case "$key" in
            LEGACY_SERVICE_EXISTED) if [ "$value" = "1" ]; then LEGACY_SERVICE_EXISTED=1; fi ;;
            LEGACY_SERVICE_ACTIVE)  if [ "$value" = "1" ]; then LEGACY_SERVICE_ACTIVE=1; fi ;;
            SERVICE_EXISTED)        if [ "$value" = "1" ]; then SERVICE_EXISTED=1; fi ;;
        esac
    done < "$meta"
}

# cleanup_install_residue deletes files this install attempt created
# in the NEW layout that did not exist when the snapshot was taken
# (tar restore only overwrites manifest entries; it never deletes).
# The deletion set is closed and provable: the known single-file
# install outputs plus everything under INSTALL_ROOT -- each entry is
# removed only when it is absent from the snapshot manifest. The
# backup directory itself (which holds the snapshot being restored
# from) is never touched, and neither is anything outside the listed
# paths, so post-snapshot user data elsewhere cannot be harmed.
cleanup_install_residue() {
    local p entry rel
    for p in "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH" "/usr/bin/sctl"; do
        if [ -e "$p" ] || [ -L "$p" ]; then
            rel="${p#/}"
            if ! manifest_has "$rel"; then
                rm -f "$p" || return 1
            fi
        fi
    done
    if [ -d "$INSTALL_ROOT" ]; then
        while IFS= read -r -d '' entry; do
            case "$entry" in
                "$BACKUP_DIR"|"$BACKUP_DIR"/*) continue ;;
            esac
            rel="${entry#/}"
            if manifest_has "$rel"; then
                continue
            fi
            if [ -d "$entry" ] && [ ! -L "$entry" ]; then
                # Deepest-first order: only drop directories that the
                # cleanup (or the install) left empty.
                rmdir "$entry" 2>/dev/null || true
            else
                rm -f "$entry" || return 1
            fi
        done < <(find "$INSTALL_ROOT" -mindepth 1 -depth -print0)
    fi
}

rollback_install() {
    log_warn "Rolling back installation"
    # Validate the entire snapshot before touching any live file.
    if [ -z "$BACKUP_PATH" ] || [ -z "$BACKUP_DIGEST" ] ||
        ! (cd "$BACKUP_PATH" && printf '%s\n' "$BACKUP_DIGEST" | sha256sum -c - >/dev/null); then
        log_error "Missing or incomplete backup, refusing rollback"
        return 1
    fi
    load_snapshot_meta
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl stop "$SERVICE_NAME" || { log_error "Cannot stop service for rollback"; return 1; }
    fi
    if systemctl is-active --quiet "$LEGACY_SERVICE_NAME"; then
        systemctl stop "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    # Remove new-layout files this install created (absent from the
    # snapshot manifest) BEFORE restoring, so a failed install cannot
    # leave a mixed old/new layout behind (F-NO-01-24 rework).
    if ! cleanup_install_residue; then
        log_error "Rollback residue cleanup failed"
        return 1
    fi
    if ! tar -C / --extract --preserve-permissions --no-recursion --file="$BACKUP_PATH/state.tar" \
        --null --files-from="$BACKUP_PATH/manifest"; then
        log_error "Backup restore failed"
        return 1
    fi
    # Remove files this install created that are not in the snapshot
    # (F-NO-01-29): restoring pre-existing files alone would leave a
    # mixed new/old state behind while reporting success.
    local created rel_path
    for created in "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH" "$CONFIG_FILE" "$CREDENTIALS_FILE" "$INSTALL_META" "$INSTALLER_COPY_PATH" /usr/bin/sctl; do
        rel_path="${created#/}"
        if ! tr '\0' '\n' <"$BACKUP_PATH/manifest" | grep -qxF "$rel_path"; then
            rm -f "$created"
        fi
    done
    load_health_port_from_config "$CONFIG_FILE"
    systemctl daemon-reload || true
    if [ "$SERVICE_EXISTED" -eq 1 ] || [ -f "$SERVICE_PATH" ]; then
        systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 || true
        if ! wait_for_health; then
            log_error "Rollback completed but restored service did not become healthy"
            show_recent_logs
            return 1
        fi
    else
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    # Restore the legacy layout's runtime state (F-NO-01-24 rework):
    # if the old unit existed before migration and was active, bring
    # it back up and verify; if it was not running, leave it stopped.
    if [ "$LEGACY_SERVICE_EXISTED" -eq 1 ]; then
        if [ ! -f "$LEGACY_SERVICE_PATH" ]; then
            log_error "Rollback restored files but legacy unit ${LEGACY_SERVICE_PATH} is missing"
            return 1
        fi
        if [ "$LEGACY_SERVICE_ACTIVE" -eq 1 ]; then
            systemctl reset-failed "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
            if ! systemctl start "$LEGACY_SERVICE_NAME"; then
                log_error "Rollback restored legacy files but could not start ${LEGACY_SERVICE_NAME}"
                return 1
            fi
            if ! systemctl is-active --quiet "$LEGACY_SERVICE_NAME"; then
                log_error "Rollback restored legacy files but ${LEGACY_SERVICE_NAME} is not active"
                return 1
            fi
            log_info "Legacy service ${LEGACY_SERVICE_NAME} restored and active"
        fi
    fi
    log_warn "Rollback complete"
}

on_error() {
    local exit_code=$?
    local line_no=${1:-unknown}
    if [ "$exit_code" -ne 0 ]; then
        log_error "Install failed at line ${line_no} (exit=${exit_code})"
        if [ -n "$BACKUP_PATH" ]; then
            rollback_install || true
        elif [ "$BACKUP_STOPPED" -eq 1 ]; then
            systemctl start "$SERVICE_NAME" || log_error "Could not resume service after backup failure"
        fi
    fi
    cleanup_tmp
    exit "$exit_code"
}
trap 'on_error $LINENO' ERR
trap cleanup_tmp EXIT

usage() {
    cat <<'HELP'

  snode Installer

  ACTIONS:
    install      Install or reconcile the configured deployment (default)
    upgrade      Upgrade binary and restart service
    uninstall    Remove installed service and binary (config kept unless --purge)
    status       Show current installation status
    help         Show this help

  MODES (auto-detected from --node-id or --machine-id if omitted):
    --mode node      Panel single-node mode (default)
    --mode machine   Panel machine mode

  REQUIRED FOR NODE MODE:
    --panel, -a      Panel URL
    --token, -t      Panel server token (deprecated: visible in ps/history; prefer SNODE_TOKEN env)
    --node-id, -n    Node ID

  REQUIRED FOR MACHINE MODE:
    --panel, -a       Panel URL
    --token, -t       Machine token (deprecated: visible in ps/history; prefer XBOARD_NODE_TOKEN env for panel-issued installs, SNODE_TOKEN env otherwise)
    --machine-id      Machine ID

  OPTIONAL:
    --node-type, -T     Explicit node type for node mode
    --kernel, -k        singbox or xray (default: singbox)
    --version           Release version or latest (default: latest)
    --binary            Use a local snode binary path instead of downloading
    --sctl-binary      Use a local sctl binary path instead of downloading
    --health-port       Local health port (default: 65530, 0 disables, max 65535)
    --gomemlimit        Runtime GOMEMLIMIT value, e.g. 256MiB
    --gogc              Runtime GOGC value, e.g. 50
    --force-reconfigure Overwrite an existing install even if mode/target changed
    --allow-insecure-download  Allow an http:// SNODE_DOWNLOAD_BASE (plaintext, unauthenticated; refused by default)
    --allow-unverified-local-binary  Use a local binary (--binary/--sctl-binary or ./snode/./sctl) that has no matching SHA256SUMS entry
    --purge             With uninstall, delete /etc/snode too
    --yes, -y           Non-interactive confirmation for destructive operations

  EXAMPLES:
    sudo env SNODE_TOKEN=TOKEN bash install.sh --panel https://panel.example.com --node-id 1
    sudo env XBOARD_NODE_TOKEN=TOKEN bash install.sh --panel https://panel.example.com --machine-id 1
    sudo bash install.sh upgrade
    sudo bash install.sh uninstall --purge --yes

HELP
}

require_arg_value() {
    # F-NO-01-17: a valued option must be followed by a real value.
    # Missing value (end of args, or the next token is another known
    # option) is a named error, not an unbound-variable crash under
    # set -u and not a silently swallowed option name.
    local opt="$1"; shift
    if [ $# -lt 1 ] || [ -z "$1" ]; then
        log_error "Option ${opt} requires a value"
        usage
        exit 1
    fi
    case "$1" in
        --mode|--panel|--api|--token|--node-id|--node-type|--machine-id|--kernel|--version|--binary|--sctl-binary|--xbctl-binary|--health-port|--gomemlimit|--gogc|--force-reconfigure|--purge|--yes|--help|-a|-t|-n|-T|-k|-y|-h)
            log_error "Option ${opt} requires a value (got option-like token: $1)"
            usage
            exit 1
            ;;
    esac
}

parse_args() {
    local positional=()
    local action_explicit=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --mode|--panel|-a|--api|--token|-t|--node-id|-n|--node-type|-T|--machine-id|--kernel|-k|--version|--binary|--sctl-binary|--xbctl-binary|--health-port|--gomemlimit|--gogc)
                require_arg_value "$1" ${2+"$2"}
                ;;
        esac
        case "$1" in
            install|upgrade|uninstall|status|help)
                ACTION="$1"
                action_explicit=1
                shift
                ;;
            --mode)
                MODE="$2"
                shift 2
                ;;
            --panel|-a|--api)
                PANEL_URL="$2"
                shift 2
                ;;
            --token|-t)
                TOKEN="$2"
                log_warn "--token on the command line is visible in ps and shell history; prefer the SNODE_TOKEN environment variable"
                shift 2
                ;;
            --node-id|-n)
                NODE_ID="$2"
                shift 2
                ;;
            --node-type|-T)
                NODE_TYPE="$2"
                shift 2
                ;;
            --machine-id)
                MACHINE_ID="$2"
                shift 2
                ;;
            --kernel|-k)
                KERNEL_TYPE="$2"
                shift 2
                ;;
            --version)
                RELEASE_VERSION="$2"
                shift 2
                ;;
            --binary)
                BINARY_SOURCE="$2"
                shift 2
                ;;
            --sctl-binary|--xbctl-binary)
                CLI_BINARY_SOURCE="$2"
                shift 2
                ;;
            --health-port)
                HEALTH_PORT="$2"
                HEALTH_PORT_EXPLICIT=1
                shift 2
                ;;
            --gomemlimit)
                RUNTIME_GOMEMLIMIT="$2"
                shift 2
                ;;
            --gogc)
                RUNTIME_GOGC="$2"
                shift 2
                ;;
            --force-reconfigure)
                FORCE_RECONFIGURE=1
                shift
                ;;
            --allow-insecure-download)
                ALLOW_INSECURE_DOWNLOAD=1
                shift
                ;;
            --allow-unverified-local-binary)
                ALLOW_UNVERIFIED_LOCAL=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            --yes|-y)
                YES=1
                shift
                ;;
            --help|-h)
                ACTION="help"
                shift
                ;;
            --*)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done

    if [ ${#positional[@]} -gt 0 ]; then
        if [ "$action_explicit" -eq 1 ] || [ ${#positional[@]} -gt 1 ]; then
            log_error "Unexpected arguments: ${positional[*]}"
            usage
            exit 1
        fi
        ACTION="${positional[0]}"
    fi

    # Validate the action here, before main() performs anything with
    # system side effects (dependency installs included): a mistyped
    # action must fail immediately (F-NO-01-18).
    case "$ACTION" in
        install|upgrade|uninstall|status|help) ;;
        *)
            log_error "Unknown action: $ACTION"
            usage
            exit 1
            ;;
    esac

    case "$KERNEL_TYPE" in
        singbox|SingBox|SINGBOX) KERNEL_TYPE="singbox" ;;
        xray|Xray|XRAY) KERNEL_TYPE="xray" ;;
        *) ;;
    esac

    # Auto-detect mode from arguments when --mode is not specified.
    if [ -z "$MODE" ]; then
        if [ -n "$MACHINE_ID" ]; then
            MODE="machine"
        else
            MODE="node"
        fi
    fi

    case "$MODE" in
        node|machine) ;;
        *)
            log_error "Unsupported mode: $MODE"
            usage
            exit 1
            ;;
    esac
}

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Please run as root or with sudo"
        exit 1
    fi
}

detect_arch() {
    local raw
    raw=$(uname -m)
    case "$raw" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *)
            log_error "Unsupported architecture: $raw"
            exit 1
            ;;
    esac
}

detect_os() {
    # F-NO-01-19: never source /etc/os-release (that executes it as shell
    # code with root privileges and pollutes this script's namespace).
    # Parse only the ID= assignment as data.
    OS="unknown"
    if [ -f /etc/os-release ]; then
        local parsed_id
        parsed_id=$(grep -m1 '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"\'' ')
        if [ -n "$parsed_id" ]; then
            OS="$parsed_id"
        fi
    fi
}

ensure_systemd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        log_error "systemd is required for this installer"
        exit 1
    fi
    if [ ! -d /run/systemd/system ]; then
        log_error "This host does not appear to be running systemd"
        exit 1
    fi
}

run_with_retry() {
    local attempts="$1"
    local delay="$2"
    shift 2
    local i=1
    while [ "$i" -le "$attempts" ]; do
        if "$@"; then
            return 0
        fi
        if [ "$i" -lt "$attempts" ]; then
            log_warn "Command failed, retrying in ${delay}s: $*"
            sleep "$delay"
        fi
        i=$((i + 1))
    done
    return 1
}

install_dependencies() {
    case "$OS" in
        ubuntu|debian)
            DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get update -qq
            DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get install -y -qq curl ca-certificates >/dev/null 2>&1
            ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf >/dev/null 2>&1; then
                run_with_retry 5 3 dnf install -y -q curl ca-certificates >/dev/null 2>&1
            else
                run_with_retry 5 3 yum install -y -q curl ca-certificates >/dev/null 2>&1
            fi
            ;;
        *)
            log_warn "OS ${OS} is not in the official support set; continuing best-effort"
            ;;
    esac
}

ensure_service_user() {
    # The systemd unit runs snode as this dedicated user (F-NO-01-27);
    # create it idempotently before any file is installed for it.
    if id "$SERVICE_USER" >/dev/null 2>&1; then
        return
    fi
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir "$INSTALL_ROOT" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null \
            || useradd --system --no-create-home --home-dir "$INSTALL_ROOT" --shell /bin/false "$SERVICE_USER"
    elif command -v adduser >/dev/null 2>&1; then
        adduser -S -D -H -h "$INSTALL_ROOT" "$SERVICE_USER"
    else
        log_error "Cannot create service user ${SERVICE_USER}: neither useradd nor adduser available"
        exit 1
    fi
}

ensure_dirs() {
    mkdir -p "$INSTALL_ROOT" "$BACKUP_DIR"
    chmod 700 "$INSTALL_ROOT"
    chown "$SERVICE_USER" "$INSTALL_ROOT" 2>/dev/null || true
}

validate_positive_int() {
    local label="$1"
    local value="$2"
    if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -le 0 ]; then
        log_error "${label} must be a positive integer, got: ${value}"
        exit 1
    fi
}

validate_install_request() {
    if [ -z "$PANEL_URL" ]; then
        log_error "Panel URL is required"
        exit 1
    fi
    if [ -z "$TOKEN" ]; then
        log_error "Token is required"
        exit 1
    fi
    # F-NO-01-26: runtime knobs must be validated at the input point.
    # Previously a non-numeric --gogc was silently dropped by the
    # 2>/dev/null comparison in render_config, and --gomemlimit was
    # passed through completely unchecked.
    if [ -n "$RUNTIME_GOGC" ] && ! [[ "$RUNTIME_GOGC" =~ ^[0-9]+$ ]]; then
        log_error "gogc must be a non-negative integer, got: ${RUNTIME_GOGC}"
        exit 1
    fi
    if [ -n "$RUNTIME_GOMEMLIMIT" ] && ! [[ "$RUNTIME_GOMEMLIMIT" =~ ^[0-9]+(\.[0-9]+)?(B|KiB|MiB|GiB|TiB|KB|MB|GB|TB)?$ ]]; then
        log_error "gomemlimit must look like 256MiB / 1GiB / 1073741824, got: ${RUNTIME_GOMEMLIMIT}"
        exit 1
    fi
    # F-NO-01-36: panel URL must be an http(s) URL with a host, checked
    # here at the input point instead of failing obscurely at connect time.
    if ! [[ "$PANEL_URL" =~ ^https?://[^[:space:]/]+ ]]; then
        log_error "Panel URL must be an http:// or https:// URL with a host, got: ${PANEL_URL}"
        exit 1
    fi
    if ! [[ "$HEALTH_PORT" =~ ^[0-9]+$ ]] || [ "${#HEALTH_PORT}" -gt 5 ] || [ "$HEALTH_PORT" -gt 65535 ]; then
        log_error "health-port must be an integer between 0 and 65535"
        exit 1
    fi
    if [ "$HEALTH_PORT" -eq 0 ]; then
        HEALTH_ENABLED=0
    fi
    case "$KERNEL_TYPE" in
        singbox|xray) ;;
        *)
            log_error "Kernel must be singbox or xray"
            exit 1
            ;;
    esac
    case "$MODE" in
        node)
            validate_positive_int "Node ID" "$NODE_ID"
            ;;
        machine)
            validate_positive_int "Machine ID" "$MACHINE_ID"
            ;;
    esac
}

detect_current_state() {
    local has_binary=0 has_config=0 has_service=0
    [ -x "$BINARY_PATH" ] && has_binary=1
    [ -f "$CONFIG_FILE" ] && has_config=1
    [ -f "$SERVICE_PATH" ] && has_service=1

    if [ "$has_binary" -eq 0 ] && [ "$has_config" -eq 0 ] && [ "$has_service" -eq 0 ]; then
        CURRENT_STATE="fresh"
    elif [ "$has_binary" -eq 1 ] && [ "$has_config" -eq 1 ] && [ "$has_service" -eq 1 ]; then
        CURRENT_STATE="installed"
    else
        CURRENT_STATE="partial"
    fi
}

require_reconfigure_confirmation() {
    # Only an already-installed deployment can be reconfigured.
    if [ "$CURRENT_STATE" != "installed" ] || [ ! -f "$CONFIG_FILE" ]; then
        return
    fi
    # Read the existing deployment identity from the live config.
    local existing_panel existing_mode existing_id requested_id changed=""
    existing_panel=$(grep -m1 'url:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*url:[[:space:]]*//; s/[" ]//g')
    if grep -q 'machine_id:' "$CONFIG_FILE" 2>/dev/null; then
        existing_mode="machine"
        existing_id=$(grep -m1 'machine_id:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*machine_id:[[:space:]]*//' | tr -cd '0-9')
    else
        existing_mode="node"
        existing_id=$(grep -m1 'node_id:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*node_id:[[:space:]]*//' | tr -cd '0-9')
    fi
    requested_id="$NODE_ID"
    if [ "$MODE" = "machine" ]; then
        requested_id="$MACHINE_ID"
    fi
    # F-NO-01-21: a token-only change is also an identity change and
    # must pass the same --force-reconfigure guard. Compare values only
    # (never log them). Skipped when either side has no plaintext token
    # to compare (e.g. token_env indirection in the existing config).
    local existing_token=""
    existing_token=$(grep -m1 'token:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*token:[[:space:]]*//; s/[" ]//g')
    if [ -n "$existing_panel" ] && [ "$existing_panel" != "$PANEL_URL" ]; then
        changed="panel URL (${existing_panel} -> ${PANEL_URL})"
    elif [ -n "$existing_token" ] && [ -n "$TOKEN" ] && [ "$existing_token" != "$TOKEN" ]; then
        changed="token (rotated)"
    elif [ "$existing_mode" != "$MODE" ]; then
        changed="mode (${existing_mode} -> ${MODE})"
    elif [ -n "$existing_id" ] && [ -n "$requested_id" ] && [ "$existing_id" != "$requested_id" ]; then
        changed="target id (${existing_id} -> ${requested_id})"
    fi
    if [ -z "$changed" ]; then
        return
    fi
    if [ "$FORCE_RECONFIGURE" -eq 1 ]; then
        log_warn "Reconfiguring existing install (${changed}); proceeding because --force-reconfigure was given"
        return
    fi
    log_error "Existing install differs in ${changed}; re-run with --force-reconfigure to overwrite it"
    exit 1
}

select_binary_source() {
    if [ -n "$BINARY_SOURCE" ]; then
        if [ ! -f "$BINARY_SOURCE" ]; then
            log_error "Binary source not found: $BINARY_SOURCE"
            exit 1
        fi
        echo "$BINARY_SOURCE"
        return
    fi
    if [ -f "./snode" ]; then
        echo "./snode"
        return
    fi
    if [ -f "./snode-linux-${ARCH}" ]; then
        echo "./snode-linux-${ARCH}"
        return
    fi
    echo ""
}


# migrate_legacy_install moves a pre-rename install (/etc/xboard-node,
# xboard-node.service, old binaries/meta) to the neutral layout.
migrate_legacy_install() {
    if [ ! -d "$LEGACY_INSTALL_ROOT" ] && [ ! -f "$LEGACY_SERVICE_PATH" ] && [ ! -e "$LEGACY_BINARY_PATH" ]; then
        return 0
    fi
    log_step "Migrating legacy install from ${LEGACY_INSTALL_ROOT}"
    if [ -f "$LEGACY_SERVICE_PATH" ]; then
        systemctl stop "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$LEGACY_SERVICE_PATH"
    fi
    if [ -d "$LEGACY_INSTALL_ROOT" ]; then
        if [ ! -d "$INSTALL_ROOT" ]; then
            mv "$LEGACY_INSTALL_ROOT" "$INSTALL_ROOT"
        else
            # Merge: move only files missing at the destination, never
            # overwrite new-layout state, then drop the legacy tree.
            # Any failed move aborts the migration and keeps the
            # legacy tree intact (same fail-closed rule as the Go side).
            local merge_failed=0 rel
            # Carry symlinks as well as regular files (F-NO-01-25): the
            # old loop matched only -type f, so symlinks were left behind
            # and then deleted with the tree - silent data loss on the
            # "successful" merge path.
            while IFS= read -r -d '' rel; do
                if [ ! -e "${INSTALL_ROOT}/${rel}" ] && [ ! -L "${INSTALL_ROOT}/${rel}" ]; then
                    mkdir -p "${INSTALL_ROOT}/$(dirname "$rel")" || { merge_failed=1; break; }
                    mv "${LEGACY_INSTALL_ROOT}/${rel}" "${INSTALL_ROOT}/${rel}" || { merge_failed=1; break; }
                fi
            done < <(cd "$LEGACY_INSTALL_ROOT" && find . \( -type f -o -type l \) -print0)
            # Preserve empty directories too; non-empty ones are
            # recreated implicitly by the moves above.
            while IFS= read -r -d '' rel; do
                mkdir -p "${INSTALL_ROOT}/${rel}" || { merge_failed=1; break; }
            done < <(cd "$LEGACY_INSTALL_ROOT" && find . -type d -empty -print0)
            if [ "$merge_failed" -ne 0 ]; then
                log_error "Legacy migration failed while merging ${LEGACY_INSTALL_ROOT}; legacy tree preserved, aborting"
                return 1
            fi
            rm -rf "$LEGACY_INSTALL_ROOT"
        fi
    fi
    rm -f "$LEGACY_BINARY_PATH" "$LEGACY_CLI_PATH" /usr/bin/xbctl 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true
}

resolve_download_url() {
    local artifact="$1"
    if [ "$RELEASE_VERSION" = "latest" ]; then
        DOWNLOAD_URL="$(effective_download_base)/latest/download/${artifact}"
    else
        DOWNLOAD_URL="$(effective_download_base)/download/${RELEASE_VERSION}/${artifact}"
    fi
}

resolve_checksums_url() {
    if [ "$RELEASE_VERSION" = "latest" ]; then
        CHECKSUMS_URL="$(effective_download_base)/latest/download/SHA256SUMS"
    else
        CHECKSUMS_URL="$(effective_download_base)/download/${RELEASE_VERSION}/SHA256SUMS"
    fi
}

# Fail-closed SHA256 verification for downloaded artifacts. The expected
# digest comes from the SHA256SUMS manifest published in the same release
# as the artifact itself; an unreachable manifest, a missing entry or a
# digest mismatch aborts before the artifact is executed or installed.
# Note the trust-anchor limitation documented at effective_download_base:
# manifest and artifact share one origin, so this is a transport /
# partial-compromise check, not proof of publisher authenticity.
verify_downloaded_artifact() {
    local file_path="$1"
    local artifact="$2"
    validate_download_base
    resolve_checksums_url
    local sums_file="$TMP_DIR/SHA256SUMS.${artifact}"
    if ! curl -fsSL "${DOWNLOAD_CURL_ARGS[@]}" "$CHECKSUMS_URL" -o "$sums_file"; then
        log_error "Failed to download SHA256SUMS manifest from ${CHECKSUMS_URL}; refusing unverified artifact ${artifact}"
        exit 1
    fi
    local expected actual
    expected=$(awk -v name="$artifact" '{n=$2; sub(/^\*/, "", n); if (n == name) {print tolower($1); exit}}' "$sums_file")
    if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        log_error "No valid SHA256 entry for ${artifact} in ${CHECKSUMS_URL}; refusing unverified artifact"
        exit 1
    fi
    actual=$(sha256sum "$file_path" | awk '{print tolower($1)}')
    if [ "$actual" != "$expected" ]; then
        log_error "SHA256 mismatch for ${artifact}: expected ${expected}, got ${actual}; refusing to install"
        exit 1
    fi
    log_info "SHA256 verified for ${artifact}"
}

# verify_local_artifact <file> <canonical-artifact-name>
# Local binaries (explicit --binary/--sctl-binary, or auto-detected
# ./snode, ./snode-linux-*, ./sctl, ./sctl-linux-*) are NOT trusted by
# default (F-NO-01-22 / F-NO-01-23): anyone able to write into the
# directory the installer runs from could otherwise plant a trojan that
# is executed and installed as root. The file must match a SHA256SUMS
# entry in a manifest found next to the binary, next to this installer
# script, or in the current directory (first manifest found wins; the
# entry may use the file's basename or the canonical artifact name).
# A digest mismatch is a hard failure. Only when no manifest/entry
# exists may the operator explicitly opt in with
# SNODE_ALLOW_UNVERIFIED_LOCAL=1 / --allow-unverified-local-binary.
verify_local_artifact() {
    local file_path="$1"
    local artifact="$2"
    local base_name
    base_name=$(basename "$file_path")
    local script_dir=""
    if [ -n "${0:-}" ] && [ -f "$0" ]; then
        script_dir=$(cd "$(dirname "$0")" && pwd)
    fi
    local dirs=("$(dirname "$file_path")")
    if [ -n "$script_dir" ]; then
        dirs+=("$script_dir")
    fi
    dirs+=(".")
    local manifest="" d
    for d in "${dirs[@]}"; do
        if [ -f "${d}/SHA256SUMS" ]; then
            manifest="${d}/SHA256SUMS"
            break
        fi
    done
    local expected=""
    if [ -n "$manifest" ]; then
        expected=$(awk -v n1="$base_name" -v n2="$artifact" '{n=$2; sub(/^\*/, "", n); if (n == n1 || n == n2) {print tolower($1); exit}}' "$manifest")
    fi
    if [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        local actual
        actual=$(sha256sum "$file_path" | awk '{print tolower($1)}')
        if [ "$actual" != "$expected" ]; then
            log_error "SHA256 mismatch for local binary ${file_path}: manifest ${manifest} expects ${expected}, got ${actual}; refusing to run it"
            exit 1
        fi
        log_info "SHA256 verified for local binary ${file_path} (manifest ${manifest})"
        return 0
    fi
    if [ "$ALLOW_UNVERIFIED_LOCAL" = "1" ]; then
        log_warn "Using UNVERIFIED local binary ${file_path} by explicit operator opt-in (--allow-unverified-local-binary)"
        return 0
    fi
    log_error "Refusing unverified local binary ${file_path}: no SHA256SUMS entry for ${base_name} / ${artifact} found next to the binary, next to the installer, or in the current directory. Place a SHA256SUMS there, or pass --allow-unverified-local-binary if you accept the risk."
    exit 1
}

stage_binary() {
    local staged="$TMP_DIR/snode"
    local local_src
    local_src=$(select_binary_source)
    if [ -n "$local_src" ]; then
        log_step "Using local binary: ${local_src}"
        verify_local_artifact "$local_src" "snode-linux-${ARCH}"
        cp "$local_src" "$staged"
    else
        validate_download_base
        resolve_download_url "snode-linux-${ARCH}"
        log_step "Downloading binary: ${DOWNLOAD_URL}"
        if ! curl -fsSL "${DOWNLOAD_CURL_ARGS[@]}" "$DOWNLOAD_URL" -o "$staged"; then
            log_error "Failed to download binary from ${DOWNLOAD_URL}"
            exit 1
        fi
        verify_downloaded_artifact "$staged" "snode-linux-${ARCH}"
    fi
    chmod +x "$staged"
    if ! "$staged" -v >/dev/null 2>&1; then
        log_error "Downloaded binary failed version check"
        exit 1
    fi
}

stage_sctl() {
    local staged="$TMP_DIR/sctl"
    local local_src=""
    if [ -n "$CLI_BINARY_SOURCE" ]; then
        if [ ! -f "$CLI_BINARY_SOURCE" ]; then
            log_error "sctl binary source not found: $CLI_BINARY_SOURCE"
            exit 1
        fi
        local_src="$CLI_BINARY_SOURCE"
    elif [ -f "./sctl" ]; then
        local_src="./sctl"
    elif [ -f "./sctl-linux-${ARCH}" ]; then
        local_src="./sctl-linux-${ARCH}"
    fi
    if [ -n "$local_src" ]; then
        log_step "Using local sctl binary: ${local_src}"
        verify_local_artifact "$local_src" "sctl-linux-${ARCH}"
        cp "$local_src" "$staged"
    else
        validate_download_base
        resolve_download_url "sctl-linux-${ARCH}"
        log_step "Downloading sctl: ${DOWNLOAD_URL}"
        if ! curl -fsSL "${DOWNLOAD_CURL_ARGS[@]}" "$DOWNLOAD_URL" -o "$staged"; then
            log_error "Failed to download sctl from ${DOWNLOAD_URL}"
            exit 1
        fi
        verify_downloaded_artifact "$staged" "sctl-linux-${ARCH}"
    fi
    chmod +x "$staged"
    if ! "$staged" version > /dev/null 2>&1; then
        log_error "Downloaded sctl failed version check"
        exit 1
    fi
}

render_config() {
    local init_args=(
        config init
        --mode "$MODE"
        --panel-url "$PANEL_URL"
        --kernel "${KERNEL_TYPE:-singbox}"
        --health-port "${HEALTH_PORT:-0}"
        --version "$RELEASE_VERSION"
        --output "$TMP_DIR/config.yml"
        --credentials-out "$TMP_DIR/credentials.env"
        --meta "$TMP_DIR/install-meta.json"
        --install-root "$INSTALL_ROOT"
    )
    if [ -f "$CONFIG_FILE" ]; then
        init_args+=(--config "$CONFIG_FILE")
    fi
    if [ -f "$CREDENTIALS_FILE" ]; then
        init_args+=(--credentials-in "$CREDENTIALS_FILE")
    fi
    if [ "$MODE" = "machine" ]; then
        init_args+=(--machine-id "$MACHINE_ID")
    else
        init_args+=(--node-id "$NODE_ID")
        if [ -n "$NODE_TYPE" ]; then
            init_args+=(--node-type "$NODE_TYPE")
        fi
    fi
    if [ -n "$RUNTIME_GOMEMLIMIT" ]; then
        init_args+=(--gomemlimit "$RUNTIME_GOMEMLIMIT")
    fi
    if [ -n "$RUNTIME_GOGC" ] && [ "$RUNTIME_GOGC" -gt 0 ] 2>/dev/null; then
        init_args+=(--gogc "$RUNTIME_GOGC")
    fi

    local output
    output=$(SCTL_TOKEN="$TOKEN" "$TMP_DIR/sctl" "${init_args[@]}") || {
        log_error "sctl config init failed"
        exit 1
    }

    INSTANCE_ID=$(echo "$output" | grep '^INSTANCE_ID=' | cut -d= -f2-)
    chmod 600 "$TMP_DIR/credentials.env"
}

render_service() {
    cat >"$TMP_DIR/${SERVICE_NAME}" <<EOF_UNIT
[Unit]
Description=Node Backend
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_ROOT}
EnvironmentFile=-${CREDENTIALS_FILE}
ExecStart=${BINARY_PATH} -c ${CONFIG_FILE}
Restart=always
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_ROOT}
ProtectHome=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

snapshot_files() {
    local path
    # NUL-delimited paths relative to /, including dotfiles and instance trees.
    find -H "${INSTALL_ROOT#/}" -mindepth 1 -path "${BACKUP_DIR#/}" -prune -o -print0 || return 1
    # Legacy layout too (F-NO-01-24): the backup is taken BEFORE
    # migrate_legacy_install runs, so rollback can restore the
    # pre-rename unit, binaries and config tree as well.
    if [ -d "$LEGACY_INSTALL_ROOT" ]; then
        find -H "${LEGACY_INSTALL_ROOT#/}" -mindepth 1 -print0 || return 1
    fi
    for path in "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH" "$LEGACY_BINARY_PATH" "$LEGACY_CLI_PATH" "$LEGACY_SERVICE_PATH" "/usr/bin/xbctl"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            printf '%s\0' "${path#/}" || return 1
        fi
    done
}

backup_existing_state() {
    local stage final digest
    BACKUP_PATH=""
    BACKUP_DIGEST=""
    SERVICE_EXISTED=0
    if [ -f "$SERVICE_PATH" ]; then
        SERVICE_EXISTED=1
    fi
    # Record the legacy layout's pre-migration runtime state
    # (F-NO-01-24 rework): whether the old unit exists and whether it
    # is active. rollback_install uses this (persisted in the
    # snapshot's snapshot-meta, below) to restart xboard-node.service
    # after a failed install only if it was running before.
    LEGACY_SERVICE_EXISTED=0
    LEGACY_SERVICE_ACTIVE=0
    if [ -f "$LEGACY_SERVICE_PATH" ]; then
        LEGACY_SERVICE_EXISTED=1
    fi
    if systemctl is-active --quiet "$LEGACY_SERVICE_NAME"; then
        LEGACY_SERVICE_ACTIVE=1
    fi
    mkdir -p "$BACKUP_DIR" || return 1
    stage=$(mktemp -d "$BACKUP_DIR/.pending.XXXXXXXX") || return 1
    final="$BACKUP_DIR/$(date +%Y%m%d-%H%M%S)-${stage##*.}"
    # Flush agent state and hold writers stopped through replacement.
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl stop "$SERVICE_NAME" || return 1
        BACKUP_STOPPED=1
    fi
    (cd / && snapshot_files) > "$stage/manifest" || return 1
    tar -C / --create --no-recursion --file="$stage/state.tar" \
        --null --files-from="$stage/manifest" || return 1
    tar -C / --compare --no-recursion --file="$stage/state.tar" \
        --null --files-from="$stage/manifest" || return 1
    (cd / && snapshot_files) | cmp -s - "$stage/manifest" || return 1
    printf 'SERVICE_EXISTED=%s\nLEGACY_SERVICE_EXISTED=%s\nLEGACY_SERVICE_ACTIVE=%s\n' \
        "$SERVICE_EXISTED" "$LEGACY_SERVICE_EXISTED" "$LEGACY_SERVICE_ACTIVE" \
        > "$stage/snapshot-meta" || return 1
    digest=$(cd "$stage" && sha256sum manifest state.tar snapshot-meta) || return 1
    printf '%s\n' "$digest" > "$stage/SHA256SUMS" || return 1
    (cd "$stage" && sha256sum -c SHA256SUMS >/dev/null) || return 1
    mv -T "$stage" "$final" || return 1
    BACKUP_DIGEST="$digest"
    BACKUP_PATH="$final"
    prune_backups
}

prune_backups() {
    # Retention for state snapshots (F-NO-01-28): every install/upgrade
    # adds a full snapshot including credentials.env; keep only the
    # newest BACKUP_KEEP snapshots so token copies and disk usage do
    # not grow without bound.
    local entries=() entry count i
    while IFS= read -r entry; do
        entries+=("$entry")
    done < <(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name '????????-??????-*' | sort)
    count=${#entries[@]}
    if [ "$count" -gt "$BACKUP_KEEP" ]; then
        for ((i = 0; i < count - BACKUP_KEEP; i++)); do
            rm -rf "${entries[i]}"
        done
    fi
}

stop_existing_service() {
    if [ -f "$SERVICE_PATH" ] || systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
}

install_cli_link() {
    # F-NO-01-35: /usr/bin/sctl may belong to the admin or another tool.
    # Only replace it when it is absent, already a symlink, or already
    # points at our CLI; never silently overwrite a foreign regular file.
    if [ -e "$CLI_LINK_PATH" ] && [ ! -L "$CLI_LINK_PATH" ]; then
        log_warn "${CLI_LINK_PATH} exists and is not a symlink; leaving it untouched (use ${CLI_PATH} directly)"
        return 0
    fi
    ln -sf "$CLI_PATH" "$CLI_LINK_PATH" 2>/dev/null || true
}

remove_cli_link() {
    # F-NO-01-35: on uninstall, remove /usr/bin/sctl only when it is a
    # symlink pointing at our CLI (i.e. created by this installer).
    if [ -L "$CLI_LINK_PATH" ] && [ "$(readlink "$CLI_LINK_PATH")" = "$CLI_PATH" ]; then
        rm -f "$CLI_LINK_PATH" 2>/dev/null || true
    fi
}

install_staged_files() {
    stop_existing_service
    install -m 755 "$TMP_DIR/snode" "$BINARY_PATH"
    install -m 600 "$TMP_DIR/config.yml" "$CONFIG_FILE"
    install -m 600 "$TMP_DIR/credentials.env" "$CREDENTIALS_FILE"
    chown "$SERVICE_USER" "$CONFIG_FILE" "$CREDENTIALS_FILE"
    install -m 644 "$TMP_DIR/install-meta.json" "$INSTALL_META"
    if [ -f "$0" ] && [ "$(realpath "$0")" != "$(realpath "$INSTALLER_COPY_PATH" 2>/dev/null || echo "$INSTALLER_COPY_PATH")" ]; then
        install -m 755 "$0" "$INSTALLER_COPY_PATH"
    fi
    install -m 755 "$TMP_DIR/sctl" "$CLI_PATH"
    install_cli_link
    install -m 644 "$TMP_DIR/${SERVICE_NAME}" "$SERVICE_PATH"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" > /dev/null 2>&1
}

wait_for_health() {
    if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        return 1
    fi
    if [ "$HEALTH_ENABLED" -eq 0 ]; then
        return 0
    fi
    local attempt=0
    local max_attempts=30
    while [ "$attempt" -lt "$max_attempts" ]; do
        if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
            return 1
        fi
        if curl -fsS "http://127.0.0.1:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

show_recent_logs() {
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
    fi
}

start_service() {
    if systemctl is-enabled "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl restart "$SERVICE_NAME"
    else
        systemctl start "$SERVICE_NAME"
    fi
    if ! wait_for_health; then
        log_error "Service failed health check"
        show_recent_logs
        return 1
    fi
}

perform_install() {
    validate_install_request
    TMP_DIR=$(mktemp -d)
    ensure_service_user
    ensure_dirs
    # Backup BEFORE legacy migration (F-NO-01-24): migration deletes
    # the old unit, binaries and config tree, so the state snapshot
    # must exist first for rollback_install to restore the legacy
    # layout too. snapshot_files covers both layouts.
    backup_existing_state
    migrate_legacy_install
    detect_current_state
    require_reconfigure_confirmation
    stage_binary
    stage_sctl
    render_config
    render_service
    install_staged_files
    start_service

    log_info "Installation succeeded"
    log_info "Service: ${SERVICE_NAME}"
    log_info "Config: ${CONFIG_FILE}"
    log_info "Credentials: ${CREDENTIALS_FILE}"
    if [ "$HEALTH_ENABLED" -eq 1 ]; then
        log_info "Health: http://127.0.0.1:${HEALTH_PORT}/healthz"
    fi
    log_info "CLI: ${CLI_PATH}  (run '${CLI_PATH} list' if sctl is not in PATH)"
}

perform_upgrade() {
    detect_current_state
    if [ "$CURRENT_STATE" = "fresh" ]; then
        log_warn "No existing install found; falling back to install"
        perform_install
        return
    fi
    if [ "$HEALTH_PORT_EXPLICIT" -eq 0 ]; then
        load_health_port_from_config "$CONFIG_FILE"
    fi
    TMP_DIR=$(mktemp -d)
    ensure_service_user
    ensure_dirs
    # Backup BEFORE legacy migration (F-NO-01-24), same rule as
    # perform_install: the snapshot must cover the legacy layout
    # before migration deletes any of it.
    backup_existing_state
    migrate_legacy_install
    stage_binary
    stage_sctl
    render_service
    backup_existing_state
    # The unit now runs as the service user; hand existing state files
    # over so the service can still read them after the switch.
    chown "$SERVICE_USER" "$CONFIG_FILE" "$CREDENTIALS_FILE" 2>/dev/null || true
    install -m 755 "$TMP_DIR/snode" "$BINARY_PATH"
    install -m 755 "$TMP_DIR/sctl" "$CLI_PATH"
    install_cli_link
    install -m 644 "$TMP_DIR/${SERVICE_NAME}" "$SERVICE_PATH"
    systemctl daemon-reload
    systemctl restart "$SERVICE_NAME"
    if ! wait_for_health; then
        log_error "Upgrade health check failed"
        show_recent_logs
        return 1
    fi
    log_info "Upgrade succeeded"
}

confirm_uninstall() {
    if [ "$YES" -eq 1 ]; then
        return
    fi
    echo
    read -r -p "Proceed with uninstall? [y/N]: " answer
    if ! [[ "$answer" =~ ^[Yy]$ ]]; then
        log_warn "Uninstall cancelled"
        exit 0
    fi
}

perform_uninstall() {
    confirm_uninstall
    if [ -f "$SERVICE_PATH" ]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$SERVICE_PATH"
        systemctl daemon-reload || true
    fi
    rm -f "$BINARY_PATH"
    rm -f "$CLI_PATH"
    remove_cli_link
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$INSTALL_ROOT"
        log_info "Removed ${INSTALL_ROOT}"
    else
        rm -f "$INSTALL_META"
        # Credentials never survive an uninstall (F-NO-01-31): the panel
        # token must not linger on a retired node. Config is preserved,
        # but the token must be supplied again on reinstall.
        rm -f "$CREDENTIALS_FILE"
        # Backup snapshots embed a copy of credentials.env (snapshot_files
        # includes it), so they must not survive an uninstall either
        # (F-NO-01-31, selection 1): delete the whole BACKUP_DIR, which is
        # installer-owned state, not user data. Config itself is preserved.
        if ! rm -rf "$BACKUP_DIR"; then
            log_error "Failed to remove backup snapshots under ${BACKUP_DIR}"
            return 1
        fi
        log_info "Credentials removed; config preserved under ${INSTALL_ROOT}"
    fi
    log_info "Uninstall complete"
}

perform_status() {
    detect_current_state
    echo
    echo -e "${BOLD}snode install status${NC}"
    echo "  state:   ${CURRENT_STATE}"
    if [ -f "$INSTALL_META" ]; then
        echo "  meta:    ${INSTALL_META}"
        if [ -x "$CLI_PATH" ]; then
            "$CLI_PATH" list 2>/dev/null || true
        else
            # Simple key extraction from JSON (no Python needed)
            local val
            for key in config_mode version latest_instance_id instance_count updated_at; do
                val=$(sed -n "s/.*\"${key}\": *\"\{0,1\}\([^\"]*\)\"\{0,1\}.*/\1/p" "$INSTALL_META" | head -1)
                val="${val%,}"  # strip trailing comma from numeric JSON values
                [ -n "$val" ] && echo "  ${key}: ${val}"
            done
        fi
    fi
    if [ -f "$SERVICE_PATH" ]; then
        echo "  service: ${SERVICE_NAME}"
        systemctl status "$SERVICE_NAME" --no-pager || true
    fi
}

INSTALL_LOCK_FILE="/var/lock/snode-install.lock"

acquire_install_lock() {
    # Serialise install/upgrade/uninstall (F-NO-01-33): concurrent runs
    # share BACKUP_PATH and the same target paths and can interleave
    # into a mixed-version install or roll back each other's work. The
    # fd stays open for the lifetime of this process.
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$INSTALL_LOCK_FILE"
        if ! flock -n 9; then
            log_error "Another snode installer process is running (lock: $INSTALL_LOCK_FILE); refusing to run concurrently"
            exit 1
        fi
    else
        log_warn "flock not available; running without an install lock"
    fi
}

main() {
    parse_args "$@"
    case "$ACTION" in
        help)
            usage
            exit 0
            ;;
        status)
            ensure_systemd
            perform_status
            exit 0
            ;;
    esac

    check_root
    detect_arch
    detect_os
    ensure_systemd

    # Uninstall must not depend on the network or on installing
    # anything (F-NO-01-32): dispatch it before install_dependencies.
    if [ "$ACTION" = "uninstall" ]; then
        acquire_install_lock
        perform_uninstall
        exit 0
    fi

    install_dependencies

    case "$ACTION" in
        install)
            acquire_install_lock
            perform_install
            ;;
        upgrade)
            acquire_install_lock
            perform_upgrade
            ;;
        *)
            log_error "Unknown action: $ACTION"
            usage
            exit 1
            ;;
    esac
}

main "$@"
