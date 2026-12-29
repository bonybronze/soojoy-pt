#!/usr/bin/env bash
set -euo pipefail

: "${KALI_PASSWORD:?KALI_PASSWORD 必须通过环境变量提供}"

echo "root:${KALI_PASSWORD}" | chpasswd

mkdir -p /run/sshd
ssh-keygen -A

chmod 600 /etc/ssh/ssh_host_*_key 2>/dev/null || true
chown root:root /etc/ssh/ssh_host_*_key 2>/dev/null || true

sed -i -E 's/^#?[[:space:]]*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i -E 's/^#?[[:space:]]*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
grep -qE '^PermitRootLogin' /etc/ssh/sshd_config || echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config
grep -qE '^PasswordAuthentication' /etc/ssh/sshd_config || echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config

if [ -s /data/kali-packages.list ]; then
  cat > /data/boot-reinstall.sh <<'EOS'
set -u
LOG=/data/kali-reinstall.log
echo "[$(date '+%F %T')] boot reinstall start" >> "$LOG"
while pgrep -x apt-get >/dev/null 2>&1 || pgrep -x dpkg >/dev/null 2>&1; do sleep 5; done
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >>"$LOG" 2>&1
PKGS=$(sort -u /data/kali-packages.list)
apt-get install -y --no-install-recommends $PKGS >>"$LOG" 2>&1
if command -v httpx-toolkit >/dev/null 2>&1 && ! command -v httpx >/dev/null 2>&1; then
  ln -sf "$(command -v httpx-toolkit)" /usr/local/bin/httpx
fi
echo "[$(date '+%F %T')] boot reinstall finished rc=$?" >> "$LOG"
EOS
  chmod +x /data/boot-reinstall.sh
  setsid bash /data/boot-reinstall.sh </dev/null >/dev/null 2>&1 &
  echo "[kali] scheduled persistent-tool reinstall in background"
fi

if command -v httpx-toolkit >/dev/null 2>&1 && ! command -v httpx >/dev/null 2>&1; then
  ln -sf "$(command -v httpx-toolkit)" /usr/local/bin/httpx || true
fi

echo "[kali] sshd starting on 0.0.0.0:22"
exec /usr/sbin/sshd -D -e
