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
for command_name in curl tar sha256sum awk getent groupadd useradd install grep; do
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
  "/etc/systemd/system/$AGENT_SERVICE_NAME"
install -o root -g root -m 0644 "$temporary_dir/$AGENT_EBPF_SERVICE_NAME" \
  "/etc/systemd/system/$AGENT_EBPF_SERVICE_NAME"
install -o root -g shield-agent -m 0640 "$temporary_dir/$AGENT_ENV_EXAMPLE" \
  "$AGENT_CONFIG_DIR/agent.env.example"

if [[ ! -f "$AGENT_CONFIG_DIR/agent.env" ]]; then
  install -o root -g shield-agent -m 0640 "$temporary_dir/$AGENT_ENV_EXAMPLE" \
    "$AGENT_CONFIG_DIR/agent.env"
fi

systemctl daemon-reload

printf 'SHIELD-Prime Agent files installed; neither %s nor %s was enabled or started.\n' \
  "$AGENT_SERVICE_NAME" "$AGENT_EBPF_SERVICE_NAME"
printf 'Next steps before starting one agent profile:\n'
printf '  1. Place your Ed25519 public key in %s/keys/ (0640 root:shield-agent)\n' "$AGENT_CONFIG_DIR"
printf '  2. Place your signed ByteScope (and optional rules) .shld bundle in %s/bundles/\n' "$AGENT_CONFIG_DIR"
printf '  3. (Optional Hub shipping) Enroll as shield-agent into %s/node_keys (creates 0600 node.ed25519.seed)\n' "$AGENT_STATE_DIR"
printf '  4. Review %s/agent.env, then enable ONE mutually exclusive profile:\n' "$AGENT_CONFIG_DIR"
printf '     Polling-only (no Linux capabilities): sudo systemctl enable --now %s\n' "$AGENT_SERVICE_NAME"
printf '     CO-RE eBPF (CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH): sudo systemctl enable --now %s\n' "$AGENT_EBPF_SERVICE_NAME"
