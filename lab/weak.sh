#!/bin/bash
# Deliberately weak services. Lab use only.
cert() { openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 5 -subj /CN=weak.lab -addext subjectAltName=DNS:weak.lab -keyout /lab/k.pem -out /lab/c.pem 2>/dev/null; chmod 644 /lab/*.pem; }
cert
echo root:root | chpasswd; chmod 644 /etc/shadow; useradd -m scan; echo scan:scan-lab-1 | chpasswd; useradd -o -u 0 -M toor
mkdir -p /run/slapd /run/sshd /srv/pub /var/run/vsftpd/empty /run/mysqld /run/named /srv/ftp; chown openldap /run/slapd
ssh-keygen -A >/dev/null
/usr/sbin/sshd -o PasswordAuthentication=yes -o PermitRootLogin=yes -o KexAlgorithms=+diffie-hellman-group14-sha1 -o Ciphers=+3des-cbc -o MACs=+hmac-md5 -o HostKeyAlgorithms=+ssh-rsa
printf 'listen=YES\nanonymous_enable=YES\nlocal_enable=NO\nsecure_chroot_dir=/var/run/vsftpd/empty\nanon_root=/srv/ftp\nbackground=YES\n' > /lab/ftp.conf; vsftpd /lab/ftp.conf
redis-server --protected-mode no --bind 0.0.0.0 --daemonize yes >/dev/null
memcached -u nobody -l 0.0.0.0 -d
memcached -u nobody -l 0.0.0.0 -p 0 -U 11211 -d
cat > /etc/samba/smb.conf <<C
[global]
workgroup = LABGROUP
server min protocol = NT1
server signing = disabled
map to guest = Bad User
restrict anonymous = 0
[public]
path = /srv/pub
guest ok = yes
[finance]
path = /srv/pub
C
smbd -D
printf '[data]\npath=/srv/pub\n[private]\npath=/srv/pub\nauth users=bob\nsecrets file=/lab/rs\n' > /lab/rsync.conf; echo bob:x > /lab/rs; chmod 600 /lab/rs; rsync --daemon --config=/lab/rsync.conf
printf 'listener 1883\nallow_anonymous true\n' > /lab/mq.conf; mosquitto -d -c /lab/mq.conf 2>/dev/null
cat > /lab/named.conf <<C
options { directory "/var/cache/bind"; recursion yes; allow-recursion { any; }; allow-transfer { any; }; dnssec-validation no; };
zone "weak.lab" { type primary; file "/lab/zone"; };
zone "example.com" { type primary; file "/lab/ex"; };
C
printf '$TTL 60\n@ IN SOA ns a 1 60 60 60 60\n@ IN NS ns\nns IN A 127.0.0.1\n@ IN A 127.0.0.2\n' > /lab/ex; printf '$TTL 60\n@ IN SOA ns a 1 60 60 60 60\n@ IN NS ns\nns IN A 127.0.0.1\nsecret IN A 10.9.8.7\n' > /lab/zone; named -u bind -c /lab/named.conf
printf 'rocommunity public\nagentAddress udp:161\n' > /lab/snmp.conf; snmpd -C -c /lab/snmp.conf 2>/dev/null
sed -i 's/^#*bind-address.*/bind-address=0.0.0.0/' /etc/mysql/mariadb.conf.d/50-server.cnf; echo -e '[mysqld]\nskip-ssl' > /etc/mysql/mariadb.conf.d/99.cnf
echo "create user if not exists lab@'%' identified by 'lab';" > /lab/i.sql; mariadbd --user=mysql --init-file=/lab/i.sql >/dev/null 2>&1 &
P=$(ls -d /etc/postgresql/*/main); echo 'host all all 0.0.0.0/0 trust' > $P/pg_hba.conf; printf "listen_addresses='*'\nssl=off\n" >> $P/postgresql.conf; pg_ctlcluster $(basename $(dirname $P)) main start
# LDAP readable by everyone, as Debian ships it
slapd -h ldap:/// -u openldap -g openldap 2>/dev/null
cat > /etc/nginx/nginx.conf <<C
events {}
http { server { listen 80; listen 443 ssl; ssl_certificate /lab/c.pem; ssl_certificate_key /lab/k.pem; ssl_protocols TLSv1 TLSv1.1 TLSv1.2; ssl_ciphers ALL:COMPLEMENTOFALL:@SECLEVEL=0; location / { return 200 "<title>Weak lab</title>"; } }
  server { listen 8081; location = / { return 302 /login; } location / { default_type text/html; return 200 "<form method=post><input name=u><input type=password name=p></form>"; } } }
C
nginx
Xvnc :1 -SecurityTypes None -rfbport 5901 -listen tcp -ac -BlacklistThreshold 10000 >/dev/null 2>&1 &
sed -i 's/^dc_local_interfaces.*/dc_local_interfaces=""/' /etc/exim4/update-exim4.conf.conf; update-exim4.conf 2>/dev/null; exim4 -bd 2>/dev/null &
sed -i 's/^security_layer=.*/security_layer=rdp/' /etc/xrdp/xrdp.ini; xrdp --nodaemon >/dev/null 2>&1 &
rpcbind
# SSH on an unusual port must still be recognised
/usr/sbin/sshd -p 2222
# The same services with well-known default logins, on other ports.
redis-server --port 6380 --requirepass foobared --bind 0.0.0.0 --daemonize yes >/dev/null
mosquitto_passwd -b -c /lab/mqd admin admin 2>/dev/null; chmod 644 /lab/mqd; printf 'listener 1884\nallow_anonymous false\npassword_file /lab/mqd\n' > /lab/mqd.conf; mosquitto -d -c /lab/mqd.conf 2>/dev/null
printf '\xdb\xd8\x3c\xfd\x72\x7a\x14\x58' > /lab/vncpw # the word "password", as VNC stores it
Xvnc :2 -SecurityTypes VncAuth -PasswordFile /lab/vncpw -rfbport 5902 -listen tcp -BlacklistThreshold 10000 >/dev/null 2>&1 &
V=$(ls /etc/postgresql); pg_createcluster $V two -p 5433 >/dev/null; echo 'host all all 0.0.0.0/0 scram-sha-256' >> /etc/postgresql/$V/two/pg_hba.conf; echo "listen_addresses='*'" >> /etc/postgresql/$V/two/postgresql.conf; pg_ctlcluster $V two start; su postgres -c "psql -p 5433 -c \"alter user postgres password 'postgres'\"" >/dev/null
for i in $(seq 20); do mariadb -e "create user if not exists admin@'%' identified by 'admin'" 2>/dev/null && break; sleep 1; done
echo ready; sleep infinity
