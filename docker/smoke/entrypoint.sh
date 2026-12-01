#!/usr/bin/env bash
set -euo pipefail

ssh-keygen -A >/dev/null 2>&1 || true
mkdir -p /run/sshd /var/lib/apt/periodic
touch /var/lib/apt/periodic/update-success-stamp /var/cache/apt/pkgcache.bin 2>/dev/null || true
/usr/sbin/sshd

STORAGE_DRIVER="overlay2"
if [ "$(stat -f -c %T /var/lib/docker 2>/dev/null || echo unknown)" = "overlayfs" ]; then
  STORAGE_DRIVER="vfs"
fi

DOCKERD_ARGS=(
  --host=unix:///var/run/docker.sock
  --storage-driver="${STORAGE_DRIVER}"
  --bip=10.202.0.1/24
)

DIN_DNS="$(awk '{gsub(/\r/, "")} /^nameserver[[:space:]]+/ && NF >= 2 && $2 != "::1" && $2 !~ /^127\./ {print $2; exit}' /etc/resolv.conf 2>/dev/null || true)"
if [ -n "${DIN_DNS}" ]; then
  DOCKERD_ARGS+=(--dns="${DIN_DNS}")
fi

dockerd "${DOCKERD_ARGS[@]}" >/var/log/dockerd.log 2>&1 &

exec sleep infinity
