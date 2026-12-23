#!/bin/sh
# Only the SSH server is new. Every other package stays as old as the image.
if [ "$1" = build ]; then
  if command -v apk; then apk add --no-cache openssh-server; elif command -v dnf; then dnf install -y openssh-server; else apt-get update && apt-get install -y --no-install-recommends openssh-server; fi
  exit
fi
ssh-keygen -A >/dev/null; mkdir -p /run/sshd
adduser -D scan 2>/dev/null || useradd -m scan 2>/dev/null
echo 'scan:scan-lab-1' | chpasswd
rm -f /run/nologin /var/run/nologin
/usr/sbin/sshd -o PasswordAuthentication=yes; echo ready; exec sleep infinity
