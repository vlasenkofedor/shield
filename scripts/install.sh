#!/usr/bin/env bash
set -Eeuo pipefail

readonly REPOSITORY="vlasenkofedor/shield"
readonly INSTALL_DIR="/usr/local/bin"
readonly LIBEXEC_DIR="/usr/local/libexec"
readonly HUB_DATA_DIR="/var/lib/shield/data"
readonly HUB_SERVICE_NAME="shield-hub.service"
readonly AGENT_SERVICE_NAME="shield-agent.service"
readonly AGENT_EBPF_SERVICE_NAME="shield-agent-ebpf.service"
readonly AGENT_ENV_EXAMPLE="shield-agent.env.example"
readonly AGENT_START_SCRIPT="shield-agent-start"
readonly AGENT_CONFIG_DIR="/etc/shield-agent"
readonly AGENT_STATE_DIR="/var/lib/shield-agent"

die() {
  printf 'shield installer: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: install.sh [--role hub|agent] [--version latest|vX.Y.Z]

Roles:
  hub    Installs shield-cli and starts shield-hub.service on 127.0.0.1:8787.
         Use a TLS reverse proxy for remote access.
  agent  Installs shield-cli, shield-agent.service (polling-only),
         shield-agent-ebpf.service (CO-RE eBPF), helper script, and shared
         config template under /etc/shield-agent/agent.env without enabling or
         starting either service. Keys, signed bundles, and optional Hub
         enrollment must be configured before enabling one profile.
USAGE
}

verify_checksum() {
  local dir="$1"
  local asset="$2"
  local checksum_line
  checksum_line="$(awk -v name="$asset" '$2 == name { print; exit }' "$dir/SHA256SUMS")"
  [[ -n "$checksum_line" ]] || die "checksum entry missing for $asset"
  printf '%s\n' "$checksum_line" | (cd "$dir" && sha256sum --check --status -) \
    || die "checksum verification failed for $asset"
}

unit_enabled_state() {
  local unit="$1"
  local state
  state="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
  printf '%s' "$state"
}

validate_agent_config_access() {
  local config_dir="$1"
  local env_file="$2"
  local agent_gid dir_meta dir_uid dir_gid dir_mode file_meta file_uid file_gid file_mode

  agent_gid="$(getent group shield-agent 2>/dev/null | awk -F: '{print $3}')"
  [[ -n "$agent_gid" ]] \
    || die "required group 'shield-agent' does not exist; inspect existing installation manually before upgrading"

  [[ -d "$config_dir" && ! -L "$config_dir" ]] \
    || die "unsafe config directory: $config_dir must be a real directory (not a symlink); fix and re-run"
  dir_meta="$(stat -c '%u %g %a' "$config_dir" 2>/dev/null)" \
    || die "cannot stat $config_dir; check directory permissions and re-run"
  read -r dir_uid dir_gid dir_mode <<< "$dir_meta"
  [[ "$dir_uid" == "0" && "$dir_gid" == "$agent_gid" ]] \
    || die "unsafe ownership on $config_dir (uid=$dir_uid gid=$dir_gid, expected root:shield-agent); fix with chown root:shield-agent $config_dir"
  (( (8#$dir_mode & 0027) == 0 && (8#$dir_mode & 0050) == 0050 )) \
    || die "unsafe or unreadable permissions on $config_dir (mode=$dir_mode, expected 0750 or 0550 so shield-agent can traverse without write access); fix with chmod 0750 $config_dir"

  [[ -f "$env_file" && -r "$env_file" && ! -L "$env_file" ]] \
    || die "cannot read agent config: $env_file is missing, unreadable, or a symlink; inspect config manually and re-run"
  file_meta="$(stat -c '%u %g %a' "$env_file" 2>/dev/null)" \
    || die "cannot stat $env_file; check permissions and re-run"
  read -r file_uid file_gid file_mode <<< "$file_meta"
  [[ "$file_uid" == "0" && "$file_gid" == "$agent_gid" ]] \
    || die "unsafe ownership on $env_file (uid=$file_uid gid=$file_gid, expected root:shield-agent); fix with chown root:shield-agent $env_file"
  (( (8#$file_mode & 0137) == 0 && (8#$file_mode & 0040) == 0040 )) \
    || die "unsafe or unreadable permissions on $env_file (mode=$file_mode, expected 0640 or 0440 so shield-agent can read without write access); fix with chmod 0640 $env_file"
}

read_legacy_ebpf_mode() {
  local config_dir="$1"
  local env_file="$2"
  local line_no=0 ebpf_seen=0 ebpf_val="__UNSET__"
  local raw_line line key val

  validate_agent_config_access "$config_dir" "$env_file"

  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    line_no=$((line_no + 1))
    line="${raw_line%$'\r'}"
    if [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]]; then
      continue
    fi
    if [[ ! "$line" =~ ^[[:space:]]*([A-Z_][A-Z0-9_]*)=(.*)$ ]]; then
      die "unsafe or invalid syntax in $env_file at line $line_no (expected plain KEY=VALUE without shell syntax); fix $env_file manually before upgrading"
    fi
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"

    if [[ "$val" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" == *\"* || "$val" == *\'* ]]; then
      die "unmatched or embedded quotes in $env_file at line $line_no; fix $env_file manually before upgrading"
    fi

    # shellcheck disable=SC2016
    if [[ "$val" == *'$('* || "$val" == *'${'* || "$val" == *'`'* || "$val" == *';'* || "$val" == *'|'* || "$val" == *'&'* || "$val" == *'<'* || "$val" == *'>'* || "$val" == *\"* || "$val" == *\'* ]]; then
      die "executable or shell syntax rejected in $env_file at line $line_no; remove shell expressions from $env_file before upgrading"
    fi

    if [[ "$key" == "SHIELD_EBPF" ]]; then
      ebpf_seen=$((ebpf_seen + 1))
      if (( ebpf_seen > 1 )); then
        die "duplicate SHIELD_EBPF declaration in $env_file at line $line_no; keep at most one explicit SHIELD_EBPF=0 or SHIELD_EBPF=1 before upgrading"
      fi
      ebpf_val="$val"
    fi
  done < "$env_file"

  printf '%s' "$ebpf_val"
}

role="hub"
version="latest"
while (($#)); do
  case "$1" in
    --role)
      (($# >= 2)) || die "--role requires a value"
      role="$2"
      shift 2
      ;;
    --version)
      (($# >= 2)) || die "--version requires a value"
      version="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (use --help)"
      ;;
  esac
done

case "$role" in
  hub|agent) ;;
  *) die "unsupported --role: $role (supported: hub, agent)" ;;
esac

[[ "$(id -u)" -eq 0 ]] || die "run as root, for example: sudo bash install.sh --role $role"
[[ -r /etc/os-release ]] || die "cannot identify Linux distribution"
# shellcheck disable=SC1091
source /etc/os-release
case "${ID:-}" in
  debian|ubuntu) ;;
  *) die "supported distributions: Debian and Ubuntu (detected ${ID:-unknown})" ;;
esac
command -v systemctl >/dev/null || die "systemd is required"
for command_name in curl tar sha256sum awk getent groupadd useradd install grep stat; do
  command -v "$command_name" >/dev/null || die "required command not found: $command_name"
done

case "$(uname -m)" in
  x86_64) architecture="amd64" ;;
  aarch64|arm64) architecture="arm64" ;;
  *) die "unsupported architecture: $(uname -m) (supported: x86_64, aarch64)" ;;
esac

if [[ "$version" != "latest" && ! "$version" =~ ^v[0-9]+([.][0-9]+)*([.-][A-Za-z0-9]+)*$ ]]; then
  die "invalid version: $version"
fi

if [[ "$version" == "latest" ]]; then
  release_url="https://github.com/${REPOSITORY}/releases/latest/download"
else
  release_url="https://github.com/${REPOSITORY}/releases/download/${version}"
fi
archive="shield-cli-linux-${architecture}-gnu.tar.gz"
temporary_dir="$(mktemp -d)"
trap 'rm -rf "$temporary_dir"' EXIT

curl --fail --location --silent --show-error \
  "$release_url/SHA256SUMS" --output "$temporary_dir/SHA256SUMS" \
  || die "could not download release checksums"
curl --fail --location --silent --show-error \
  "$release_url/$archive" --output "$temporary_dir/$archive" \
  || die "could not download $archive"

verify_checksum "$temporary_dir" "$archive"

tar -tzf "$temporary_dir/$archive" > "$temporary_dir/archive.list" \
  || die "could not inspect the release archive"
grep -Fxq shield-cli "$temporary_dir/archive.list" \
  || die "release archive has an unexpected layout"
mkdir "$temporary_dir/unpacked"
tar -xzf "$temporary_dir/$archive" -C "$temporary_dir/unpacked" shield-cli

if [[ "$role" == "hub" ]]; then
  curl --fail --location --silent --show-error \
    "$release_url/$HUB_SERVICE_NAME" --output "$temporary_dir/$HUB_SERVICE_NAME" \
    || die "could not download $HUB_SERVICE_NAME"
  verify_checksum "$temporary_dir" "$HUB_SERVICE_NAME"

  if ! getent group shield >/dev/null; then
    groupadd --system shield
  fi
  if ! getent passwd shield >/dev/null; then
    useradd --system --gid shield --home-dir /var/lib/shield \
      --shell /usr/sbin/nologin --no-create-home shield
  fi

  install -d -o shield -g shield -m 0700 /var/lib/shield "$HUB_DATA_DIR"
  install -o root -g root -m 0755 "$temporary_dir/unpacked/shield-cli" \
    "$INSTALL_DIR/shield-cli"
  install -o root -g root -m 0644 "$temporary_dir/$HUB_SERVICE_NAME" \
    "/etc/systemd/system/$HUB_SERVICE_NAME"

  systemctl daemon-reload
  systemctl enable "$HUB_SERVICE_NAME" >/dev/null
  if systemctl is-active --quiet "$HUB_SERVICE_NAME"; then
    systemctl restart "$HUB_SERVICE_NAME"
  else
    systemctl start "$HUB_SERVICE_NAME"
  fi

  ready=0
  for _ in {1..30}; do
    if curl --fail --silent http://127.0.0.1:8787/login >/dev/null; then
      ready=1
      break
    fi
    sleep 1
  done
  if [[ "$ready" -ne 1 ]]; then
    systemctl --no-pager --full status "$HUB_SERVICE_NAME" >&2 || true
    die "Hub did not become ready; inspect: journalctl -u $HUB_SERVICE_NAME"
  fi

  printf 'SHIELD-Prime Hub is running at http://127.0.0.1:8787/login\n'
  printf 'Bootstrap secret (first run only): sudo cat /var/lib/shield/data/bootstrap.secret\n'
  printf 'Service logs: sudo journalctl -u %s -f\n' "$HUB_SERVICE_NAME"
  exit 0
fi

# --role agent
for asset in "$AGENT_SERVICE_NAME" "$AGENT_EBPF_SERVICE_NAME" "$AGENT_ENV_EXAMPLE" "$AGENT_START_SCRIPT"; do
  curl --fail --location --silent --show-error \
    "$release_url/$asset" --output "$temporary_dir/$asset" \
    || die "could not download $asset"
  verify_checksum "$temporary_dir" "$asset"
done

# Pre-flight inspection BEFORE modifying any files or services on the host.
poll_unit_path="/etc/systemd/system/$AGENT_SERVICE_NAME"
ebpf_unit_path="/etc/systemd/system/$AGENT_EBPF_SERVICE_NAME"
install_mode="fresh"
legacy_active=0
legacy_enabled_state=""
target_service=""
split_active_unit=""

if [[ ! -e "$poll_unit_path" && ! -e "$ebpf_unit_path" ]]; then
  install_mode="fresh"
elif [[ -e "$ebpf_unit_path" ]] || { [[ -f "$poll_unit_path" ]] && grep -Fq -- '--mode polling' "$poll_unit_path"; }; then
  install_mode="split-upgrade"
  poll_en="$(unit_enabled_state "$AGENT_SERVICE_NAME")"
  ebpf_en="$(unit_enabled_state "$AGENT_EBPF_SERVICE_NAME")"
  if [[ "$poll_en" == "enabled" && "$ebpf_en" == "enabled" ]]; then
    die "both $AGENT_SERVICE_NAME and $AGENT_EBPF_SERVICE_NAME are enabled; disable one first (e.g. sudo systemctl disable --now $AGENT_EBPF_SERVICE_NAME) and re-run"
  fi
  poll_act=0
  ebpf_act=0
  systemctl is-active --quiet "$AGENT_SERVICE_NAME" && poll_act=1 || true
  systemctl is-active --quiet "$AGENT_EBPF_SERVICE_NAME" && ebpf_act=1 || true
  if [[ "$poll_act" -eq 1 && "$ebpf_act" -eq 1 ]]; then
    die "both $AGENT_SERVICE_NAME and $AGENT_EBPF_SERVICE_NAME appear active; stop one manually and re-run"
  fi
  if [[ "$poll_act" -eq 1 ]]; then
    split_active_unit="$AGENT_SERVICE_NAME"
  elif [[ "$ebpf_act" -eq 1 ]]; then
    split_active_unit="$AGENT_EBPF_SERVICE_NAME"
  fi
  if [[ -e "$AGENT_CONFIG_DIR/agent.env" || -L "$AGENT_CONFIG_DIR/agent.env" ]]; then
    validate_agent_config_access "$AGENT_CONFIG_DIR" "$AGENT_CONFIG_DIR/agent.env"
  fi
else
  install_mode="legacy-migrate"
  legacy_enabled_state="$(unit_enabled_state "$AGENT_SERVICE_NAME")"
  case "$legacy_enabled_state" in
    enabled|disabled) ;;
    *)
      die "ambiguous enabled state for legacy $AGENT_SERVICE_NAME (is-enabled=${legacy_enabled_state:-unknown}); resolve manually (stop/disable or inspect unit) before upgrading"
      ;;
  esac
  if [[ -d "/etc/systemd/system/${AGENT_SERVICE_NAME}.d" ]] \
    && grep -Rqs '.' "/etc/systemd/system/${AGENT_SERVICE_NAME}.d" 2>/dev/null; then
    die "custom systemd drop-ins found in /etc/systemd/system/${AGENT_SERVICE_NAME}.d; review and remove/migrate them manually before upgrading to split agent profiles"
  fi
  systemctl is-active --quiet "$AGENT_SERVICE_NAME" && legacy_active=1 || true

  env_file="$AGENT_CONFIG_DIR/agent.env"
  legacy_ebpf="$(read_legacy_ebpf_mode "$AGENT_CONFIG_DIR" "$env_file")"
  case "$legacy_ebpf" in
    __UNSET__|""|1)
      target_service="$AGENT_EBPF_SERVICE_NAME"
      ;;
    0)
      target_service="$AGENT_SERVICE_NAME"
      ;;
    *)
      die "invalid SHIELD_EBPF='$legacy_ebpf' in $env_file (expected 0 or 1); fix $env_file or stop/disable $AGENT_SERVICE_NAME manually before upgrading"
      ;;
  esac
fi

# Stop active agent process BEFORE replacing unit files/binary so an old process
# is never left running with stale capabilities.
if [[ "$install_mode" == "legacy-migrate" && "$legacy_active" -eq 1 ]]; then
  systemctl stop "$AGENT_SERVICE_NAME"
elif [[ "$install_mode" == "split-upgrade" && -n "$split_active_unit" ]]; then
  systemctl stop "$split_active_unit"
fi

if ! getent group shield-agent >/dev/null; then
  groupadd --system shield-agent
fi
if ! getent passwd shield-agent >/dev/null; then
  useradd --system --gid shield-agent --home-dir "$AGENT_STATE_DIR" \
    --shell /usr/sbin/nologin --no-create-home shield-agent
fi

install -d -o root -g root -m 0755 "$LIBEXEC_DIR"
install -d -o root -g shield-agent -m 0750 \
  "$AGENT_CONFIG_DIR" \
  "$AGENT_CONFIG_DIR/keys" \
  "$AGENT_CONFIG_DIR/bundles"
install -d -o shield-agent -g shield-agent -m 0700 \
  "$AGENT_STATE_DIR" \
  "$AGENT_STATE_DIR/node_keys" \
  "$AGENT_STATE_DIR/out"
install -d -o shield-agent -g shield-agent -m 0750 \
  "$AGENT_STATE_DIR/watch"

install -o root -g root -m 0755 "$temporary_dir/unpacked/shield-cli" \
  "$INSTALL_DIR/shield-cli"
install -o root -g root -m 0755 "$temporary_dir/$AGENT_START_SCRIPT" \
  "$LIBEXEC_DIR/$AGENT_START_SCRIPT"
install -o root -g root -m 0644 "$temporary_dir/$AGENT_SERVICE_NAME" \
  "$poll_unit_path"
install -o root -g root -m 0644 "$temporary_dir/$AGENT_EBPF_SERVICE_NAME" \
  "$ebpf_unit_path"
install -o root -g shield-agent -m 0640 "$temporary_dir/$AGENT_ENV_EXAMPLE" \
  "$AGENT_CONFIG_DIR/agent.env.example"

if [[ ! -f "$AGENT_CONFIG_DIR/agent.env" ]]; then
  install -o root -g shield-agent -m 0640 "$temporary_dir/$AGENT_ENV_EXAMPLE" \
    "$AGENT_CONFIG_DIR/agent.env"
fi

systemctl daemon-reload

if [[ "$install_mode" == "legacy-migrate" ]]; then
  if [[ "$legacy_enabled_state" == "enabled" ]]; then
    if [[ "$target_service" == "$AGENT_EBPF_SERVICE_NAME" ]]; then
      systemctl disable "$AGENT_SERVICE_NAME" >/dev/null
      systemctl enable "$AGENT_EBPF_SERVICE_NAME" >/dev/null
    fi
  fi
  if [[ "$legacy_active" -eq 1 ]]; then
    systemctl start "$target_service"
  fi
  printf 'SHIELD-Prime Agent migrated from legacy single unit to %s.\n' "$target_service"
  printf 'Preserved state: enabled=%s, active=%s (existing %s/agent.env was kept).\n' \
    "$legacy_enabled_state" "$([[ "$legacy_active" -eq 1 ]] && printf 'yes' || printf 'no')" "$AGENT_CONFIG_DIR"
  exit 0
fi

if [[ "$install_mode" == "split-upgrade" ]]; then
  if [[ -n "$split_active_unit" ]]; then
    systemctl start "$split_active_unit"
    printf 'SHIELD-Prime Agent upgraded and restarted %s (existing %s/agent.env and enabled state preserved).\n' \
      "$split_active_unit" "$AGENT_CONFIG_DIR"
  else
    printf 'SHIELD-Prime Agent upgraded (no profile was active; existing %s/agent.env and enabled state preserved).\n' \
      "$AGENT_CONFIG_DIR"
  fi
  exit 0
fi

printf 'SHIELD-Prime Agent files installed; neither %s nor %s was enabled or started.\n' \
  "$AGENT_SERVICE_NAME" "$AGENT_EBPF_SERVICE_NAME"
printf 'Next steps before starting one agent profile:\n'
printf '  1. Place your Ed25519 public key in %s/keys/ (0640 root:shield-agent)\n' "$AGENT_CONFIG_DIR"
printf '  2. Place your signed ByteScope (and optional rules) .shld bundle in %s/bundles/\n' "$AGENT_CONFIG_DIR"
printf '  3. (Optional Hub shipping) Enroll as shield-agent into %s/node_keys (creates 0600 node.ed25519.seed)\n' "$AGENT_STATE_DIR"
printf '  4. Review %s/agent.env, then enable ONE mutually exclusive profile:\n' "$AGENT_CONFIG_DIR"
printf '     Polling-only (no Linux capabilities): sudo systemctl enable --now %s\n' "$AGENT_SERVICE_NAME"
printf '     CO-RE eBPF (CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH): sudo systemctl enable --now %s\n' "$AGENT_EBPF_SERVICE_NAME"
