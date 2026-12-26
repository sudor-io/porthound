# Checks

What PortHound looks for. **Intrusive** checks run only with `--intrusive`. Run
`porthound templates list` for the list in your version.

## Exposure

| Check | Finds | Severity |
|---|---|---|
| `exposed-database` | Database reachable from the internet | medium |
| `exposed-windows-service` | Windows file or RPC service reachable from the internet | high |
| `exposed-remote-access` | Remote desktop reachable from the internet | medium |
| `exposed-directory` | Directory service reachable from the internet | medium |
| `exposed-file-service` | File service reachable from the internet | medium |
| `exposed-management` | Management service reachable from the internet | high |
| `exposed-telnet` | Telnet reachable from the internet | high |
| `version-disclosure` | Service announces its exact version | info |

## Windows and Active Directory, without a login

| Check | Finds | Severity |
|---|---|---|
| `smb-v1-enabled` | SMB version 1 is enabled | high |
| `smb-signing-not-required` | SMB signing is not required | medium |
| `smb-null-session` | SMB accepts anonymous sessions | info |
| `smb-anonymous-shares` | SMB share list is readable without a login | medium |
| `ldap-anonymous-read` | LDAP directory is readable without a login | high |
| `ldap-no-starttls` | LDAP does not offer encryption on this port | low |
| `rdp-nla-not-required` | RDP does not require network-level authentication | medium |
| `rdp-standard-security` | RDP accepts old RDP encryption | medium |
| `windows-host-disclosure` | Windows host and domain names are visible without a login | info |
| `msrpc-endpoint-list` | RPC endpoint list is readable without a login | low |
| `msrpc-print-spooler` | Print spooler is reachable over the network | low |
| `msrpc-deployment-services` | Windows Deployment Services is reachable over the network | low |
| `adcs-web-enrollment` | Certificate enrollment site accepts Windows logins | medium |
| `winrm-basic-without-tls` | WinRM accepts plain passwords without encryption | high |

## Databases

| Check | Finds | Severity |
|---|---|---|
| `redis-no-auth` | Redis answers without a login | critical |
| `mongodb-no-auth` | MongoDB answers without a login | critical |
| `elasticsearch-no-auth` | Elasticsearch answers without a login | critical |
| `couchdb-no-auth` | CouchDB lists databases without a login | high |
| `memcached-no-auth` | Memcached answers without a login | high |
| `memcached-udp-exposed` | Memcached answers over UDP | high |
| `postgresql-no-password` | PostgreSQL lets the main user in without a password | critical |
| `postgresql-weak-password-method` | PostgreSQL uses a weak password method | medium |
| `postgresql-no-tls` | PostgreSQL does not offer encryption | medium |
| `mysql-no-tls` | MySQL or MariaDB does not offer encryption | medium |
| `mssql-encryption-not-required` | SQL Server does not require encryption | medium |
| `mssql-unsupported` | SQL Server version is no longer supported | high |

## Remote access and files

| Check | Finds | Severity |
|---|---|---|
| `ssh-weak-key-exchange` | SSH offers weak key exchange methods | low |
| `ssh-weak-ciphers` | SSH offers weak ciphers | medium |
| `ssh-weak-macs` | SSH offers weak integrity methods | low |
| `ssh-weak-host-keys` | SSH offers weak host key types | low |
| `ssh-password-login` | SSH on the internet accepts passwords | low |
| `ssh-no-login` | SSH lets anyone in | critical |
| `ftp-anonymous` | FTP allows anonymous login | medium |
| `ftp-no-tls` | FTP does not offer encryption | medium |
| `http-login-without-tls` | Web login is not encrypted | medium |
| `telnet-cleartext` | Telnet is in use | medium |
| `vnc-no-auth` | VNC needs no password | critical |
| `vnc-weak-auth` | VNC uses weak authentication | medium |
| `nfs-world-export` | NFS folder is shared with everyone | high |
| `rsync-open-module` | rsync folder is open without a login | high |
| `rsync-module-list` | rsync folder list is readable without a login | low |
| `x11-open-display` | X11 display is open to everyone | critical |

## Infrastructure

| Check | Finds | Severity |
|---|---|---|
| `docker-api-open` | Docker API works without a login | critical |
| `dns-zone-transfer` | DNS server gives out a whole zone | medium |
| `dns-open-recursion` | DNS server answers for everyone | medium |
| `smtp-login-without-tls` | Mail server offers login without encryption | medium |
| `smtp-no-starttls` | Mail server does not offer encryption | low |
| `smtp-user-enumeration` | Mail server confirms user names | low |
| `mail-login-without-tls` | Mailbox server offers login without encryption | medium |
| `snmp-default-community` | SNMP accepts a default password **Intrusive** | high |
| `ipmi-cipher-zero` | IPMI accepts sessions without authentication | critical |
| `ipmi-anonymous` | IPMI has an anonymous account | high |
| `mqtt-anonymous` | MQTT accepts anonymous clients | high |
| `rpcbind-program-list` | RPC service list is readable without a login | low |

## TLS and certificates

| Check | Finds | Severity |
|---|---|---|
| `tls-legacy-version` | Outdated TLS versions are accepted | medium |
| `tls-weak-cipher` | Weak TLS ciphers are accepted | medium |
| `tls-certificate-expired` | TLS certificate has expired | medium |
| `tls-certificate-expiring` | TLS certificate expires soon | low |
| `tls-certificate-self-signed` | TLS certificate is self-signed | low |
| `tls-certificate-weak-signature` | TLS certificate uses a broken signature method | medium |
| `tls-certificate-short-key` | TLS certificate key is too short | medium |
| `tls-certificate-wrong-name` | TLS certificate is for another name | low |

## After any login

| Check | Finds | Severity |
|---|---|---|
| `default-login` | Service accepts a well-known default login **Intrusive** | critical |
| `os-unsupported` | Operating system no longer gets free security updates | high |
| `os-unsupported-windows` | Windows version no longer gets free security updates | high |
| `smb-ms17-010` | Windows misses the MS17-010 update (EternalBlue) | critical |
| `smb-null-accounts` | Accounts can be listed without a login | medium |
| `kerberos-user-names` | User names can be confirmed through Kerberos | low |
| `kerberos-no-preauth` | Accounts give out password material without a login | high |
| `kerberos-rc4` | Kerberos still accepts RC4 | medium |

## Inside Linux

| Check | Finds | Severity |
|---|---|---|
| `linux-restart-needed` | Restart needed to use installed updates | medium |
| `linux-extra-root-user` | Another account has full root rights | high |
| `linux-loose-file-rights` | Important files are open to every user | high |
| `linux-ssh-root-password` | SSH lets root log in with a password | medium |
| `linux-ssh-empty-passwords` | SSH accepts accounts with an empty password | high |
| `linux-aslr-off` | Memory address randomisation is not fully on | medium |
| `linux-hardlink-protection-off` | Hard link protection is off | low |
| `linux-symlink-protection-off` | Symbolic link protection is off | low |
| `linux-setuid-core-dumps` | Privileged programs can write memory dumps | low |

## Inside Windows and Active Directory

| Check | Finds | Severity |
|---|---|---|
| `windows-lsa-protection-off` | Protection for login secrets is off | low |
| `windows-wdigest-on` | Windows keeps readable passwords in memory | high |
| `windows-old-lm-login` | Old LM or NTLMv1 logins are allowed | high |
| `windows-auto-logon` | Windows logs in by itself at startup | medium |
| `windows-uac-off` | User Account Control is off | medium |
| `windows-installer-elevated` | Any user can install programs with full rights | high |
| `windows-remote-local-admin` | Local administrator accounts work over the network | medium |
| `windows-llmnr-on` | LLMNR name lookup is on | low |
| `windows-printer-drivers` | Normal users can install printer drivers | high |
| `windows-short-passwords` | Short passwords are allowed | medium |
| `windows-no-lockout` | Accounts are never locked after wrong passwords | medium |
| `ad-no-preauth-accounts` | Domain accounts give out password material without a login | high |
| `ad-service-accounts` | User accounts with a service name can be attacked offline | medium |
| `ad-password-not-required` | Accounts may have an empty password | high |
| `ad-reversible-passwords` | Accounts store a readable password | high |
| `ad-unconstrained-delegation` | Systems can act as any user who connects to them | high |
| `ad-password-never-expires` | Accounts have passwords that never expire | low |
| `ad-machine-quota` | Every user can add computers to the domain | medium |
| `ad-old-krbtgt-password` | The key that signs all domain logins is old | medium |
| `ad-many-domain-admins` | Many accounts have full control of the domain | medium |
| `ad-weak-password-rules` | The domain allows weak passwords | medium |
| `ad-no-lockout` | Domain accounts are never locked after wrong passwords | medium |
| `ad-risky-certificate-templates` | Certificates can be requested in another user's name | high |

## Built into the program

| Check | Finds |
|---|---|
| `cve-match` | Known CVEs for the version a service shows |
| `missing-updates` | Linux packages without their security updates, after a login |
| `missing-windows-updates` | Windows without its monthly updates, after a login |
| `vulnerable-program` | Installed programs and web components with known CVEs |
| `network-cleartext` | Services that accept logins without encryption |
| `network-clock-difference` | Machines whose clocks disagree |
| `network-default-logins` | All services that accepted a default login |
| `network-domain-map` | Domains, their controllers and members |
| `network-password-guessing` | User names can be found and accounts are never locked |
| `network-smb-relay` | Machines in a domain that do not require SMB signing |
| `network-ssh-key-reuse` | The same SSH host key on several machines |
| `network-tls-key-reuse` | The same TLS key on several machines |
| `network-version-spread` | The same product in different versions |
