#!/bin/bash
# The same services, set up well. Checks must stay silent here.
openssl req -x509 -newkey rsa:2048 -nodes -days 400 -subj /CN=ca.lab -keyout /lab/ca.key -out /lab/ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=strict.lab -keyout /lab/k.pem -out /lab/r.pem 2>/dev/null
openssl x509 -req -in /lab/r.pem -CA /lab/ca.pem -CAkey /lab/ca.key -CAcreateserial -days 300 -extfile <(echo subjectAltName=DNS:strict.lab) -out /lab/c.pem 2>/dev/null; chmod 644 /lab/*.pem
mkdir -p /run/slapd /run/sshd /srv/pub /var/run/vsftpd/empty /run/mysqld /run/named; chown openldap /run/slapd
ssh-keygen -A >/dev/null; /usr/sbin/sshd -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
printf 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nsecure_chroot_dir=/var/run/vsftpd/empty\nssl_enable=YES\nrsa_cert_file=/lab/c.pem\nrsa_private_key_file=/lab/k.pem\nbackground=YES\n' > /lab/ftp.conf; vsftpd /lab/ftp.conf
redis-server --requirepass secret --bind 0.0.0.0 --daemonize yes >/dev/null
printf '[global]\nworkgroup=LABGROUP\nserver min protocol=SMB3\nserver signing=mandatory\nrestrict anonymous=2\n[private]\npath=/srv/pub\n' > /etc/samba/smb.conf; smbd -D
printf '[private]\npath=/srv/pub\nlist=no\nauth users=bob\nsecrets file=/lab/rs\n' > /lab/rsync.conf; echo bob:x > /lab/rs; chmod 600 /lab/rs; rsync --daemon --config=/lab/rsync.conf
mosquitto_passwd -b -c /lab/mqp u p 2>/dev/null; chmod 644 /lab/mqp; printf 'listener 1883\nallow_anonymous false\npassword_file /lab/mqp\n' > /lab/mq.conf; mosquitto -d -c /lab/mq.conf 2>/dev/null
cat > /lab/named.conf <<C
options { directory "/var/cache/bind"; recursion no; allow-transfer { none; }; version "hidden"; };
zone "weak.lab" { type primary; file "/lab/zone"; };
C
printf '$TTL 60\n@ IN SOA ns a 1 60 60 60 60\n@ IN NS ns\nns IN A 127.0.0.1\n' > /lab/zone; named -u bind -c /lab/named.conf
printf 'agentAddress udp:161\nrocommunity n0tdefault\n' > /lab/snmp.conf; snmpd -C -c /lab/snmp.conf 2>/dev/null
sed -i 's/^#*bind-address.*/bind-address=0.0.0.0/' /etc/mysql/mariadb.conf.d/50-server.cnf; printf '[mysqld]\nssl_cert=/lab/c.pem\nssl_key=/lab/k.pem\n' > /etc/mysql/mariadb.conf.d/99.cnf
echo "create user if not exists lab@'%' identified by 'lab' require ssl;" > /lab/i.sql; mariadbd --user=mysql --init-file=/lab/i.sql >/dev/null 2>&1 &
P=$(ls -d /etc/postgresql/*/main); echo 'hostssl all all 0.0.0.0/0 scram-sha-256' > $P/pg_hba.conf; install -o postgres -m 600 /lab/k.pem /lab/pg.pem; printf "listen_addresses='*'\nssl=on\nssl_cert_file='/lab/c.pem'\nssl_key_file='/lab/pg.pem'\n" >> $P/postgresql.conf; pg_ctlcluster $(basename $(dirname $P)) main start
cat > /etc/nginx/nginx.conf <<C
events {}
http { server_tokens off; server { listen 80; return 301 https://\$host/login; } server { listen 443 ssl; ssl_certificate /lab/c.pem; ssl_certificate_key /lab/k.pem; ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256; } }
C
nginx
slapd -h 'ldap:/// ldapi:///' -u openldap -g openldap; sleep 1
printf 'dn: cn=config\nchangetype: modify\nadd: olcDisallows\nolcDisallows: bind_anon\n-\nadd: olcRequires\nolcRequires: authc\n-\nreplace: olcTLSCertificateFile\nolcTLSCertificateFile: /lab/c.pem\n-\nreplace: olcTLSCertificateKeyFile\nolcTLSCertificateKeyFile: /lab/k.pem\n' | ldapmodify -Q -Y EXTERNAL -H ldapi:///
rpcbind
# A Windows-like registry, for the login checks. The build number is an old Windows Server 2022.
useradd scan; printf 'scan-lab-1\nscan-lab-1\n' | smbpasswd -s -a scan >/dev/null
K='HKLM\Software\Microsoft\Windows NT\CurrentVersion'; net registry createkey "$K" >/dev/null
v() { net registry setvalue "$1" "$2" "$3" "$4" >/dev/null; }
v "$K" ProductName sz 'Windows Server 2022 Standard'; v "$K" CurrentBuild sz 20348; v "$K" UBR dword 2700; v "$K" InstallationType sz Server
W='HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest'; net registry createkey "$W" >/dev/null; v "$W" UseLogonCredential dword 1
U='HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\7-Zip'; net registry createkey "$U" >/dev/null; v "$U" DisplayName sz '7-Zip 19.00 (x64)'; v "$U" DisplayVersion sz 19.00
echo ready; sleep infinity
