#!/usr/bin/env bash
# One-time setup to run dns-blocker as the machine's (and LAN's) DNS server.
# Run with: sudo bash setup-system.sh
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "run this with sudo: sudo bash setup-system.sh" >&2
  exit 1
fi

DIR="$(cd "$(dirname "$0")" && pwd)"
RUN_AS="${SUDO_USER:?run this through sudo from your own account, so the service does not run as root}"
if [ ! -x "$DIR/dns-blocker" ]; then
  echo "build it first: go build -o dns-blocker ." >&2
  exit 1
fi

echo "== 1/5: disabling systemd-resolved's stub DNS listener (frees port 53) =="
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/no-stub.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF

echo "== 2/5: pointing this machine's own DNS resolution at dns-blocker =="
chattr -i /etc/resolv.conf 2>/dev/null || true
rm -f /etc/resolv.conf
cat > /etc/resolv.conf <<'EOF'
nameserver 127.0.0.1
EOF
chattr +i /etc/resolv.conf 2>/dev/null || true

echo "== 3/5: restarting systemd-resolved =="
systemctl restart systemd-resolved

echo "== 4/5: opening firewall for LAN DNS queries (tcp/udp 53) =="
firewall-cmd --permanent --add-service=dns
ZONE=$(firewall-cmd --get-zone-of-interface="$(ip route show default | awk '{print $5; exit}')" 2>/dev/null || true)
if [ -n "$ZONE" ] && [ "$ZONE" != "public" ]; then
  firewall-cmd --permanent --zone="$ZONE" --add-service=dns
fi
firewall-cmd --reload

echo "== 5/5: installing and starting the dns-blocker systemd service =="
sed -e "s|@DIR@|$DIR|g" -e "s|@USER@|$RUN_AS|g" "$DIR/dns-blocker.service" > /etc/systemd/system/dns-blocker.service
systemctl daemon-reload
systemctl enable --now dns-blocker

echo
echo "done. status:"
systemctl status dns-blocker --no-pager
