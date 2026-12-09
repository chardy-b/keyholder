#!/usr/bin/env bash
# Idempotent installer for keyholderd. Safe to re-run after `git pull` as the
# upgrade path: reinstalls the package, restarts the service, never clobbers
# an existing policy or BWS credential.
#
# Usage: sudo packaging/install.sh [--client-user USER] [--bws-token-file PATH]
#                                  [--secret-writer-token-file PATH|-] [--no-start]
#
# The isolated secret writer (keyholder-secret-writer.service) is opt-in: it is
# installed only when its encrypted credential exists or
# --secret-writer-token-file is given. keyholder.service never loads a write token.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Keep in sync with pyproject.toml (tests/test_install_script.py checks this).
BITWARDEN_SDK_REQ="bitwarden-sdk==2.1.0"

CLIENT_USER=""
BWS_TOKEN_FILE=""
SECRET_WRITER_TOKEN_FILE=""
NO_START=0

WRITER_DIR=/etc/keyholder-secret-writer
WRITER_CRED="$WRITER_DIR/bws-create-access-token.cred"
WRITER_POLICY="$WRITER_DIR/policy.yaml"
WRITER_UNIT=/etc/systemd/system/keyholder-secret-writer.service
WRITER_ENABLED=0
WRITER_FRESH_POLICY=0

log() { printf '[install] %s\n' "$*"; }
die() { printf '[install] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  echo "Usage: sudo $0 [--client-user USER] [--bws-token-file PATH] [--secret-writer-token-file PATH|-] [--no-start]"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --client-user)
      CLIENT_USER="${2:-}"; [ -n "$CLIENT_USER" ] || die "--client-user requires a value"; shift 2 ;;
    --bws-token-file)
      BWS_TOKEN_FILE="${2:-}"; [ -n "$BWS_TOKEN_FILE" ] || die "--bws-token-file requires a value"; shift 2 ;;
    --secret-writer-token-file)
      SECRET_WRITER_TOKEN_FILE="${2:-}"; [ -n "$SECRET_WRITER_TOKEN_FILE" ] || die "--secret-writer-token-file requires a value"; shift 2 ;;
    --no-start)
      NO_START=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "unknown argument: $1" ;;
  esac
done

# --- 1. Preflight ------------------------------------------------------
preflight() {
  [ "$(id -u)" -eq 0 ] || die "must be run as root (try: sudo $0)"

  command -v systemctl >/dev/null 2>&1 || die "systemctl not found; keyholder requires systemd"
  local sysd_ver
  sysd_ver="$(systemctl --version | head -1 | awk '{print $2}')"
  [ "${sysd_ver:-0}" -ge 254 ] 2>/dev/null || die "systemd >= 254 required, found $sysd_ver"

  command -v python3 >/dev/null 2>&1 || die "python3 not found"
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
    || die "python3 >= 3.11 required, found $(python3 --version 2>&1)"

  command -v bws >/dev/null 2>&1 || die "bws (Bitwarden Secrets Manager CLI) not found on PATH"

  if [ "$SECRET_WRITER_TOKEN_FILE" = "-" ] && [ ! -e /etc/keyholder/bws-access-token.cred ] && [ -z "$BWS_TOKEN_FILE" ]; then
    die "both tokens would be read from stdin; pass the read token with --bws-token-file"
  fi

  log "preflight ok: systemd $sysd_ver, $(python3 --version 2>&1), bws found, repo root $REPO_ROOT"
}

# --- 2. Users/groups -----------------------------------------------------
install_sysusers() {
  install -m 0644 "$REPO_ROOT/packaging/keyholder.sysusers.conf" /etc/sysusers.d/keyholder.conf
  systemd-sysusers /etc/sysusers.d/keyholder.conf
  log "sysusers applied: keyholder user, keyholder-clients group"

  if [ -n "$CLIENT_USER" ]; then
    if id -nG "$CLIENT_USER" 2>/dev/null | tr ' ' '\n' | grep -qx keyholder-clients; then
      log "user $CLIENT_USER already in keyholder-clients, skipped"
    else
      usermod -aG keyholder-clients "$CLIENT_USER"
      log "added $CLIENT_USER to keyholder-clients"
    fi
    log "NOTE: group membership only takes effect in new shells. Run 'newgrp keyholder-clients' or re-login as $CLIENT_USER."
  fi
}

# --- 3. Config dir ---------------------------------------------------------
install_config_dir() {
  install -d -o root -g keyholder -m 0750 /etc/keyholder
  log "config dir /etc/keyholder ready"
}

# --- 4. BWS credential -----------------------------------------------------
install_bws_credential() {
  local cred=/etc/keyholder/bws-access-token.cred
  if [ -e "$cred" ]; then
    log "BWS credential already present at $cred, leaving alone"
    return
  fi

  if [ -n "$BWS_TOKEN_FILE" ]; then
    [ -r "$BWS_TOKEN_FILE" ] || die "--bws-token-file $BWS_TOKEN_FILE is not readable"
    systemd-creds encrypt --name=bws-access-token "$BWS_TOKEN_FILE" "$cred"
  else
    local token
    read -rs -p "Enter the Bitwarden Secrets Manager access token: " token
    echo
    [ -n "$token" ] || die "no token entered"
    printf '%s' "$token" | systemd-creds encrypt --name=bws-access-token - "$cred"
    unset token
  fi

  chown root:keyholder "$cred"
  chmod 0640 "$cred"
  log "BWS credential encrypted to $cred"
  log "NOTE: this file is sealed to this host's key/TPM and cannot be copied between machines — every host must run this step itself."
}

# --- 5. Venv install ---------------------------------------------------
install_venv() {
  local venv=/opt/keyholder/venv
  local fresh=0
  if [ ! -x "$venv/bin/python3" ]; then
    python3 -m venv "$venv"
    fresh=1
    log "created venv at $venv"
  else
    log "venv at $venv already exists"
  fi

  "$venv/bin/pip" install --upgrade pip >/dev/null
  if [ "$fresh" -eq 1 ]; then
    "$venv/bin/pip" install "$REPO_ROOT"
    log "installed keyholder (with dependencies) into fresh venv"
  else
    "$venv/bin/pip" install --force-reinstall --no-deps "$REPO_ROOT"
    log "reinstalled keyholder into existing venv"
    # --no-deps above skips new dependencies; install only the pinned SDK (and its
    # own small dependency tree) without upgrading anything already present.
    "$venv/bin/pip" install "$BITWARDEN_SDK_REQ"
    log "ensured $BITWARDEN_SDK_REQ in existing venv"
  fi

  install -m 0755 "$venv/bin/keyholder"  /usr/local/bin/keyholder
  install -m 0755 "$venv/bin/keyholderd" /usr/local/bin/keyholderd
  log "entry points installed to /usr/local/bin/keyholder{,d}"
}

# --- 6. Unit + policy -------------------------------------------------------
FRESH_POLICY=0

install_unit_and_policy() {
  install -m 0644 "$REPO_ROOT/packaging/keyholder.service" /etc/systemd/system/keyholder.service
  log "service unit installed"

  local policy=/etc/keyholder/policy.yaml
  if [ -e "$policy" ]; then
    log "policy already present at $policy, leaving alone"
  else
    install -m 0640 -o root -g keyholder "$REPO_ROOT/packaging/policy.example.yaml" "$policy"
    FRESH_POLICY=1
    log "installed example policy to $policy (edit before use)"
  fi

  systemctl daemon-reload
  log "systemd units reloaded"
}

# --- 6b. Optional isolated secret writer -----------------------------------
# Write credentials never go into keyholder.service: writes live only in the
# isolated writer. Remove any drop-in an earlier design installed there.
remove_main_write_dropins() {
  local dropin=/etc/systemd/system/keyholder.service.d/bws-write-token.conf
  if [ -e "$dropin" ]; then
    rm -f "$dropin"
    systemctl daemon-reload
    log "removed stale write-token drop-in $dropin from keyholder.service"
  fi
  if [ -e /etc/keyholder/bws-write-token.cred ]; then
    log "WARNING: /etc/keyholder/bws-write-token.cred is unused; revoke that machine-account token, then delete the file"
  fi
}

install_secret_writer() {
  if [ -z "$SECRET_WRITER_TOKEN_FILE" ] && [ ! -e "$WRITER_CRED" ]; then
    if [ -e "$WRITER_UNIT" ]; then
      systemctl disable --now keyholder-secret-writer.service >/dev/null 2>&1 || true
      rm -f "$WRITER_UNIT"
      systemctl daemon-reload
      log "no writer credential: removed stale keyholder-secret-writer.service"
    else
      log "no writer credential; isolated secret writer not installed"
    fi
    return
  fi

  install -m 0644 "$REPO_ROOT/packaging/keyholder-secret-writer.sysusers.conf" /etc/sysusers.d/keyholder-secret-writer.conf
  systemd-sysusers /etc/sysusers.d/keyholder-secret-writer.conf
  install -d -o root -g keyholder-secret-writer -m 0750 "$WRITER_DIR"

  if [ -e "$WRITER_CRED" ]; then
    log "writer credential already present at $WRITER_CRED, leaving alone"
  else
    if [ "$SECRET_WRITER_TOKEN_FILE" = "-" ]; then
      systemd-creds encrypt --name=bws-create-access-token - "$WRITER_CRED"
    else
      [ -r "$SECRET_WRITER_TOKEN_FILE" ] || die "--secret-writer-token-file $SECRET_WRITER_TOKEN_FILE is not readable"
      systemd-creds encrypt --name=bws-create-access-token "$SECRET_WRITER_TOKEN_FILE" "$WRITER_CRED"
    fi
    log "writer credential encrypted to $WRITER_CRED"
  fi
  chown root:root "$WRITER_CRED"
  chmod 0600 "$WRITER_CRED"

  if [ -e "$WRITER_POLICY" ]; then
    log "writer policy already present at $WRITER_POLICY, leaving alone"
  else
    install -m 0640 -o root -g keyholder-secret-writer "$REPO_ROOT/packaging/secret-writer.policy.example.yaml" "$WRITER_POLICY"
    WRITER_FRESH_POLICY=1
    log "installed example writer policy to $WRITER_POLICY (edit before use)"
  fi

  install -m 0644 "$REPO_ROOT/packaging/keyholder-secret-writer.service" "$WRITER_UNIT"
  systemctl daemon-reload
  # A rejected writer policy must not block the main service install/restart.
  if ! /usr/local/bin/keyholderd --secret-writer-only --check-config --config "$WRITER_POLICY" --main-config /etc/keyholder/policy.yaml; then
    systemctl disable --now keyholder-secret-writer.service >/dev/null 2>&1 || true
    log "WARNING: writer policy rejected (see above); keyholder-secret-writer.service stopped and disabled"
    return
  fi
  WRITER_ENABLED=1
  log "keyholder-secret-writer.service installed"
}

start_secret_writer() {
  [ "$WRITER_ENABLED" -eq 1 ] || return 0
  if [ "$NO_START" -eq 1 ]; then
    log "--no-start given, not starting keyholder-secret-writer.service"
  elif [ "$WRITER_FRESH_POLICY" -eq 1 ]; then
    log "REMINDER: $WRITER_POLICY is the stock example. Edit it, then 'systemctl enable --now keyholder-secret-writer.service'."
  else
    systemctl enable keyholder-secret-writer.service >/dev/null
    systemctl restart keyholder-secret-writer.service
    log "keyholder-secret-writer.service (re)started"
  fi
}

# --- 7. Start ---------------------------------------------------------
start_service() {
  if [ "$NO_START" -eq 1 ]; then
    log "--no-start given, skipping service start"
    return
  fi

  if systemctl is-active --quiet keyholder.service; then
    systemctl restart keyholder.service
    log "keyholder.service restarted"
  else
    systemctl enable --now keyholder.service
    log "keyholder.service enabled and started"
  fi

  if [ "$FRESH_POLICY" -eq 1 ]; then
    log "REMINDER: /etc/keyholder/policy.yaml is the stock example. Edit it for your callers/grants, then 'systemctl restart keyholder.service' before expecting 'keyholder grants' to return anything."
  fi

  log "running keyholder doctor:"
  /usr/local/bin/keyholder doctor || true
}

main() {
  preflight
  install_sysusers
  install_config_dir
  install_bws_credential
  install_venv
  install_unit_and_policy
  remove_main_write_dropins
  start_service
  # Writer steps run after the main restart so a writer failure cannot block it.
  install_secret_writer
  start_secret_writer
  log "done"
}

main "$@"
