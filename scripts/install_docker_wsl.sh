#!/usr/bin/env bash
# Installs Docker Engine inside WSL Ubuntu (for the local Bittensor test chain).
# Run as root from Windows, no Ubuntu password needed:
#   wsl -d Ubuntu -u root -- bash scripts/install_docker_wsl.sh <your-ubuntu-username>
set -e
TARGET_USER="${1:-$SUDO_USER}"
[ "$(id -u)" = 0 ] || { echo "run as root (wsl -u root)"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
echo "=== Installing Docker ==="
apt-get update -qq
apt-get install -y -qq docker.io >/dev/null
[ -n "$TARGET_USER" ] && usermod -aG docker "$TARGET_USER" && echo "added $TARGET_USER to the docker group"
if pidof systemd >/dev/null 2>&1; then systemctl enable --now docker; else service docker start; fi
docker version --format 'Docker {{.Server.Version}} is running'
