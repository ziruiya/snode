#!/usr/bin/env bash
# Script-level regression tests for install.sh download verification,
# health-port loading and reconfigure confirmation (FIX-N1).
# Repeatable: builds a local file:// "release" fixture and drives the real
# functions from install.sh. No network, no root, no systemd required.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); echo "ok - $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
check_rc() { # name expected_rc actual_rc
    if [ "$2" -eq "$3" ]; then ok "$1"; else bad "$1 (want rc=$2 got rc=$3)"; fi
}

# Source install.sh's definitions without running main().
# F-NO-01-37: locate the entry marker explicitly and fail loudly if it
# is missing or the extraction lost expected functions. The old sed
# range silently tested the wrong object when install.sh's tail moved.
MAIN_LINE=$(grep -n '^main "\$@"$' "$REPO_ROOT/install.sh" | head -1 | cut -d: -f1)
if [ -z "$MAIN_LINE" ]; then
    echo "FAIL - cannot locate main entry marker in install.sh (F-NO-01-37)"
    exit 1
fi
head -n $((MAIN_LINE - 1)) "$REPO_ROOT/install.sh" > "$WORK/lib.sh"
grep -q '^stage_binary()' "$WORK/lib.sh" || { echo "FAIL - extracted lib.sh lost stage_binary (F-NO-01-37)"; exit 1; }
grep -q '^perform_uninstall()' "$WORK/lib.sh" || { echo "FAIL - extracted lib.sh lost perform_uninstall (F-NO-01-37)"; exit 1; }
# shellcheck disable=SC1091
source "$WORK/lib.sh"
trap - ERR EXIT
set +e

CLI_PATH="/nonexistent/sctl"
ARCH="amd64"
RELEASE_VERSION="latest"
FIX="$WORK/releases/latest/download"
mkdir -p "$FIX" "$WORK/cwd"
printf '#!/bin/sh\nexit 0\n' > "$FIX/snode-linux-amd64"
printf '#!/bin/sh\nexit 0\n' > "$FIX/sctl-linux-amd64"
DEFAULT_DOWNLOAD_BASE="file://$WORK/releases"
cd "$WORK/cwd" || exit 1

write_manifest() { # binary_sum sctl_sum
    {
        [ -n "$1" ] && echo "$1  snode-linux-amd64"
        [ -n "$2" ] && echo "$2  sctl-linux-amd64"
    } > "$FIX/SHA256SUMS"
}
BIN_SUM=$(sha256sum "$FIX/snode-linux-amd64" | awk '{print $1}')
CTL_SUM=$(sha256sum "$FIX/sctl-linux-amd64" | awk '{print $1}')
ZERO_SUM="0000000000000000000000000000000000000000000000000000000000000000"

run_stage() { # function tmpdir
    TMP_DIR="$2"
    mkdir -p "$TMP_DIR"
    ( trap - ERR EXIT; "$1" ) >/dev/null 2>&1
    return $?
}

# 1. Good checksums: both artifacts stage successfully.
write_manifest "$BIN_SUM" "$CTL_SUM"
run_stage stage_binary "$WORK/t1"; check_rc "stage_binary accepts matching SHA256" 0 $?
[ -f "$WORK/t1/snode" ] && ok "staged binary present" || bad "staged binary present"
run_stage stage_sctl "$WORK/t2"; check_rc "stage_sctl accepts matching SHA256" 0 $?

# 2. Bad checksum: must refuse.
write_manifest "$ZERO_SUM" "$CTL_SUM"
run_stage stage_binary "$WORK/t3"; [ $? -ne 0 ] && ok "stage_binary rejects mismatched SHA256" || bad "stage_binary rejects mismatched SHA256"
write_manifest "$BIN_SUM" "$ZERO_SUM"
run_stage stage_sctl "$WORK/t4"; [ $? -ne 0 ] && ok "stage_sctl rejects mismatched SHA256" || bad "stage_sctl rejects mismatched SHA256"

# 3. Missing manifest: must refuse (fail closed).
write_manifest "$BIN_SUM" "$CTL_SUM"
rm -f "$FIX/SHA256SUMS"
run_stage stage_binary "$WORK/t5"; [ $? -ne 0 ] && ok "stage_binary refuses when SHA256SUMS missing" || bad "stage_binary refuses when SHA256SUMS missing"

# 4. Manifest without the artifact entry: must refuse.
printf '%s  unrelated-artifact\n' "$BIN_SUM" > "$FIX/SHA256SUMS"
run_stage stage_sctl "$WORK/t6"; [ $? -ne 0 ] && ok "stage_sctl refuses when manifest entry missing" || bad "stage_sctl refuses when manifest entry missing"

# 5. load_health_port_from_config honours the configured port (incl. 0=off).
CFG="$WORK/config.yml"
printf 'instances:\n  - health_port: 12345\n' > "$CFG"
HEALTH_PORT=65530; HEALTH_ENABLED=1
load_health_port_from_config "$CFG"
[ "$HEALTH_PORT" = "12345" ] && [ "$HEALTH_ENABLED" = "1" ] && ok "health port loaded from config" || bad "health port loaded from config (got $HEALTH_PORT/$HEALTH_ENABLED)"
printf 'instances:\n  - health_port: 0\n' > "$CFG"
HEALTH_PORT=65530; HEALTH_ENABLED=1
load_health_port_from_config "$CFG"
[ "$HEALTH_PORT" = "0" ] && [ "$HEALTH_ENABLED" = "0" ] && ok "health port 0 disables health check" || bad "health port 0 disables health check (got $HEALTH_PORT/$HEALTH_ENABLED)"

# 6. require_reconfigure_confirmation: same identity passes, changed
#    identity is refused without --force-reconfigure and allowed with it.
printf 'instances:\n  - panel:\n      url: https://panel.example.com\n      node_id: 7\n' > "$CFG"
CONFIG_FILE="$CFG"
CURRENT_STATE="installed"
MODE="node"; NODE_ID="7"; MACHINE_ID=""; PANEL_URL="https://panel.example.com"; FORCE_RECONFIGURE=0
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
check_rc "reconfigure check passes for identical identity" 0 $?
PANEL_URL="https://other.example.com"
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "reconfigure check refuses changed panel without force flag" || bad "reconfigure check refuses changed panel without force flag"
FORCE_RECONFIGURE=1
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
check_rc "reconfigure check allows changed panel with --force-reconfigure" 0 $?


# 7. migrate_legacy_install: a failed merge move aborts and preserves
#    the legacy tree; a clean retry merges and removes it.
LEGACY_INSTALL_ROOT="$WORK/legacy-root"
INSTALL_ROOT="$WORK/new-root"
LEGACY_SERVICE_PATH="$WORK/no-legacy.service"
LEGACY_BINARY_PATH="$WORK/no-legacy-bin"
LEGACY_CLI_PATH="$WORK/no-legacy-cli"
mkdir -p "$LEGACY_INSTALL_ROOT/sub" "$INSTALL_ROOT"
printf 'old\n' > "$LEGACY_INSTALL_ROOT/sub/file.txt"
printf 'blocker\n' > "$INSTALL_ROOT/sub"
( trap - ERR EXIT; migrate_legacy_install ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "migrate merge failure aborts" || bad "migrate merge failure aborts"
[ -f "$LEGACY_INSTALL_ROOT/sub/file.txt" ] && ok "legacy tree preserved on merge failure" || bad "legacy tree preserved on merge failure"
rm -f "$INSTALL_ROOT/sub"
( trap - ERR EXIT; migrate_legacy_install ) >/dev/null 2>&1
check_rc "migrate merge succeeds on retry" 0 $?
[ -f "$INSTALL_ROOT/sub/file.txt" ] && ok "legacy file merged after retry" || bad "legacy file merged after retry"
[ ! -d "$LEGACY_INSTALL_ROOT" ] && ok "legacy tree removed after successful merge" || bad "legacy tree removed after successful merge"

# ---------------------------------------------------------------------------
# F-NO-01-38: coverage for paths that previously had no regression tests:
# parse_args missing values (17), detect_os parsing (19), token rotation
# reconfigure guard (21), runtime-knob / panel-URL validation (26/36),
# render_service output, /usr/bin/sctl link ownership (35), uninstall
# config preservation, and wget residue (34).

# 8. parse_args: missing value is a named error, and an option-like
#    token is not swallowed as a value.
( trap - ERR EXIT; parse_args --panel ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "parse_args rejects missing --panel value" || bad "parse_args rejects missing --panel value"
( trap - ERR EXIT; parse_args --token --node-id 1 ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "parse_args rejects option-like token as --token value" || bad "parse_args rejects option-like token as --token value"
( trap - ERR EXIT; parse_args --panel https://panel.example.com --token tok --node-id 3 ) >/dev/null 2>&1
check_rc "parse_args accepts a complete argument set" 0 $?

# 9. detect_os parses ID as data and does not pollute the namespace
#    (structural companion: the lib must not source /etc/os-release).
if grep -Eq '^[[:space:]]*\. /etc/os-release' "$WORK/lib.sh"; then
    bad "detect_os does not source /etc/os-release"
else
    ok "detect_os does not source /etc/os-release"
fi
ID="sentinel-id"
detect_os
[ "$ID" = "sentinel-id" ] && ok "detect_os leaves caller variables untouched" || bad "detect_os leaves caller variables untouched"
[ -n "$OS" ] && ok "detect_os sets OS" || bad "detect_os sets OS"

# 10. validate_install_request: panel URL shape (36) and runtime
#     knobs (26) are rejected at the input point.
validate_in() { # runs validate_install_request in a clean subshell
    ( trap - ERR EXIT; PANEL_URL="$1" TOKEN="tok" NODE_ID="1" MACHINE_ID="" MODE="node" KERNEL_TYPE="singbox" HEALTH_PORT="65530" HEALTH_ENABLED=1 RUNTIME_GOGC="$2" RUNTIME_GOMEMLIMIT="$3" validate_install_request ) >/dev/null 2>&1
    return $?
}
validate_in "ftp://panel.example.com" "" ""; [ $? -ne 0 ] && ok "validate rejects ftp panel URL" || bad "validate rejects ftp panel URL"
validate_in "panel.example.com" "" ""; [ $? -ne 0 ] && ok "validate rejects scheme-less panel URL" || bad "validate rejects scheme-less panel URL"
validate_in "https://panel.example.com" "abc" ""; [ $? -ne 0 ] && ok "validate rejects non-numeric gogc" || bad "validate rejects non-numeric gogc"
validate_in "https://panel.example.com" "" "banana"; [ $? -ne 0 ] && ok "validate rejects malformed gomemlimit" || bad "validate rejects malformed gomemlimit"
validate_in "https://panel.example.com" "50" "256MiB"; check_rc "validate accepts well-formed URL and runtime knobs" 0 $?

# 11. require_reconfigure_confirmation: token-only rotation (21) is
#     guarded exactly like a panel change.
printf 'instances:\n  - panel:\n      url: https://panel.example.com\n      token: old-token\n      node_id: 7\n' > "$CFG"
CONFIG_FILE="$CFG"; CURRENT_STATE="installed"
MODE="node"; NODE_ID="7"; MACHINE_ID=""; PANEL_URL="https://panel.example.com"; TOKEN="new-token"; FORCE_RECONFIGURE=0
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "reconfigure check refuses token-only rotation without force flag" || bad "reconfigure check refuses token-only rotation without force flag"
TOKEN="old-token"
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
check_rc "reconfigure check passes for identical token" 0 $?
TOKEN=""

# 12. render_service: generated unit carries the expected core fields.
TMP_DIR="$WORK/svc"; mkdir -p "$TMP_DIR"
render_service >/dev/null 2>&1
grep -q "^ExecStart=${BINARY_PATH} -c ${CONFIG_FILE}$" "$TMP_DIR/$SERVICE_NAME" && ok "render_service emits ExecStart" || bad "render_service emits ExecStart"
grep -q "^NoNewPrivileges=true$" "$TMP_DIR/$SERVICE_NAME" && ok "render_service emits NoNewPrivileges" || bad "render_service emits NoNewPrivileges"
grep -q "^WorkingDirectory=${INSTALL_ROOT}$" "$TMP_DIR/$SERVICE_NAME" && ok "render_service emits WorkingDirectory" || bad "render_service emits WorkingDirectory"

# 13. sctl link ownership (35): a foreign regular file at the link
#     path is never overwritten or removed; our own symlink is.
LINK_DIR="$WORK/link"; mkdir -p "$LINK_DIR"
CLI_LINK_PATH="$LINK_DIR/sctl"; CLI_PATH="$LINK_DIR/real-sctl"
printf 'foreign\n' > "$CLI_LINK_PATH"; printf 'ours\n' > "$CLI_PATH"
install_cli_link
[ "$(cat "$CLI_LINK_PATH")" = "foreign" ] && ok "install_cli_link preserves foreign regular file" || bad "install_cli_link preserves foreign regular file"
remove_cli_link
[ -f "$CLI_LINK_PATH" ] && ok "remove_cli_link preserves foreign regular file" || bad "remove_cli_link preserves foreign regular file"
rm -f "$CLI_LINK_PATH"; ln -s "$CLI_PATH" "$CLI_LINK_PATH"
remove_cli_link
[ ! -e "$CLI_LINK_PATH" ] && [ ! -L "$CLI_LINK_PATH" ] && ok "remove_cli_link removes installer-owned symlink" || bad "remove_cli_link removes installer-owned symlink"
rm -f "$CLI_LINK_PATH"
install_cli_link
[ -L "$CLI_LINK_PATH" ] && [ "$(readlink "$CLI_LINK_PATH")" = "$CLI_PATH" ] && ok "install_cli_link creates symlink when link path is absent" || bad "install_cli_link creates symlink when link path is absent"
install_cli_link
[ -L "$CLI_LINK_PATH" ] && [ "$(readlink "$CLI_LINK_PATH")" = "$CLI_PATH" ] && ok "install_cli_link is idempotent on its own symlink" || bad "install_cli_link is idempotent on its own symlink"

# 14. perform_uninstall (non-purge) in a sandbox: config is preserved,
#     install meta is removed, and a foreign sctl link survives.
UROOT="$WORK/uninst"; mkdir -p "$UROOT"
INSTALL_ROOT="$UROOT"; CONFIG_FILE="$UROOT/config.yml"; INSTALL_META="$UROOT/install-meta.json"
BINARY_PATH="$UROOT/snode"; CLI_PATH="$UROOT/sctl"; SERVICE_PATH="$UROOT/no.service"
printf 'cfg\n' > "$CONFIG_FILE"; printf 'meta\n' > "$INSTALL_META"; printf 'bin\n' > "$BINARY_PATH"; printf 'cli\n' > "$CLI_PATH"
CLI_LINK_PATH="$LINK_DIR/sctl"; printf 'foreign\n' > "$CLI_LINK_PATH"
PURGE=0; YES=1
( trap - ERR EXIT; perform_uninstall ) >/dev/null 2>&1
check_rc "uninstall (non-purge) succeeds in sandbox" 0 $?
[ -f "$CONFIG_FILE" ] && ok "uninstall preserves config" || bad "uninstall preserves config"
[ ! -f "$INSTALL_META" ] && ok "uninstall removes install meta" || bad "uninstall removes install meta"
[ "$(cat "$CLI_LINK_PATH")" = "foreign" ] && ok "uninstall preserves foreign sctl file" || bad "uninstall preserves foreign sctl file"

# 15. wget residue (34): install.sh must not reference wget at all.
if grep -q 'wget' "$REPO_ROOT/install.sh"; then
    bad "install.sh has no wget reference"
else
    ok "install.sh has no wget reference"
fi

echo "install-sh-test: $PASS passed, $FAIL failed"

[ "$FAIL" -eq 0 ]
