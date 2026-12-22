#!/usr/bin/env bash
# Undoes setup-system.sh: restores the default Fedora DNS setup.
# Run with: sudo bash rollback-system.sh
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "run this with sudo: sudo bash rollback-system.sh" >&2
  exit 1
fi

echo "== stopping dns-blocker service =="
systemctl disable --now dns-blocker 2>/dev/null || true
rm -f /etc/systemd/system/dns-blocker.service
systemctl daemon-reload

echo "== restoring resolv.conf =="
chattr -i /etc/resolv.conf 2>/dev/null || true
rm -f /etc/resolv.conf
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

echo "== re-enabling systemd-resolved's stub listener =="
rm -f /etc/systemd/resolved.conf.d/no-stub.conf
systemctl restart systemd-resolved

echo "== closing firewall DNS port =="
firewall-cmd --permanent --remove-service=dns || true
firewall-cmd --reload || true

echo "done. system DNS restored to default."
