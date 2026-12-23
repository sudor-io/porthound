#!/bin/bash
# Samba Active Directory domain controller.
rm -f /etc/samba/smb.conf
samba-tool domain provision --realm=CORP.LAB --domain=CORP --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass='L4b-only-pass' --use-rfc2307 --option="posix:eadb=/var/lib/samba/eadb.tdb" > /lab/provision.log 2>&1 || tail -5 /lab/provision.log
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
samba -D
sleep 4
add() { samba-tool user create "$1" 'L4b-user-pass' >/dev/null 2>&1; }
for u in scan roast nopre alice; do add $u; done
samba-tool spn add HTTP/web.corp.lab roast >/dev/null
D=DC=corp,DC=lab; DB=/var/lib/samba/private/sam.ldb
printf "dn: CN=nopre,CN=Users,$D\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 4194816\n" | ldbmodify -H $DB >/dev/null
samba-tool computer create old-app >/dev/null 2>&1
printf "dn: CN=old-app,CN=Computers,$D\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 528384\n" | ldbmodify -H $DB >/dev/null
echo ready; sleep infinity
