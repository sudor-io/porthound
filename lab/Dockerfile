# Test lab for PortHound: deliberately weak and deliberately strict services.
# Never expose these containers to a real network.
FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server vsftpd redis-server samba slapd ldap-utils mariadb-server \
    postgresql memcached rsync bind9 mosquitto snmpd exim4-daemon-light \
    nginx-light openssl xrdp tigervnc-standalone-server rpcbind nfs-kernel-server \
    procps iproute2 samba-ad-dc samba-ad-provision winbind krb5-config python3-minimal \
 && rm -rf /var/lib/apt/lists/*
RUN apt-get update && apt-get install -y --no-install-recommends ldb-tools && rm -rf /var/lib/apt/lists/*
COPY weak.sh strict.sh dc.sh mocks.py /lab/
COPY *.sh /lab/
RUN chmod +x /lab/*.sh
