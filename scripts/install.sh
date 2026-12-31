#!/usr/bin/env bash
set -Eeuo pipefail

readonly REPOSITORY="vlasenkofedor/shield"
readonly INSTALL_DIR="/usr/local/bin"
readonly DATA_DIR="/var/lib/shield/data"
readonly SERVICE_NAME="shield-hub.service"

die() {
  printf 'shield installer: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: install.sh [--role hub] [--version latest|vX.Y.Z]

Installs the SHIELD-Prime Hub binary and starts shield-hub.service.
The Hub listens on 127.0.0.1:8787; use a TLS reverse proxy for remote access.
USAGE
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

[[ "$role" == "hub" ]] || die "only --role hub is supported by this installer"
[[ "$(id -u)" -eq 0 ]] || die "run as root, for example: sudo bash install.sh --role hub"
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
curl --fail --location --silent --show-error \
  "$release_url/shield-hub.service" --output "$temporary_dir/$SERVICE_NAME" \
  || die "could not download the systemd unit"

for asset in "$archive" "$SERVICE_NAME"; do
  checksum_line="$(awk -v name="$asset" '$2 == name { print; exit }' "$temporary_dir/SHA256SUMS")"
  [[ -n "$checksum_line" ]] || die "checksum entry missing for $asset"
  printf '%s\n' "$checksum_line" | (cd "$temporary_dir" && sha256sum --check --status -) \
    || die "checksum verification failed for $asset"
done

tar -tzf "$temporary_dir/$archive" > "$temporary_dir/archive.list" \
  || die "could not inspect the release archive"
grep -Fxq shield-cli "$temporary_dir/archive.list" \
  || die "release archive has an unexpected layout"
mkdir "$temporary_dir/unpacked"
tar -xzf "$temporary_dir/$archive" -C "$temporary_dir/unpacked" shield-cli

if ! getent group shield >/dev/null; then
  groupadd --system shield
fi
if ! getent passwd shield >/dev/null; then
  useradd --system --gid shield --home-dir /var/lib/shield \
    --shell /usr/sbin/nologin --no-create-home shield
fi

install -d -o shield -g shield -m 0700 /var/lib/shield "$DATA_DIR"
install -o root -g root -m 0755 "$temporary_dir/unpacked/shield-cli" \
  "$INSTALL_DIR/shield-cli"
install -o root -g root -m 0644 "$temporary_dir/$SERVICE_NAME" \
  "/etc/systemd/system/$SERVICE_NAME"

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null
if systemctl is-active --quiet "$SERVICE_NAME"; then
  systemctl restart "$SERVICE_NAME"
else
  systemctl start "$SERVICE_NAME"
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
  systemctl --no-pager --full status "$SERVICE_NAME" >&2 || true
  die "Hub did not become ready; inspect: journalctl -u $SERVICE_NAME"
fi

printf 'SHIELD-Prime Hub is running at http://127.0.0.1:8787/login\n'
printf 'Bootstrap secret (first run only): sudo cat /var/lib/shield/data/bootstrap.secret\n'
printf 'Service logs: sudo journalctl -u %s -f\n' "$SERVICE_NAME"

