# Scanning with a login

With a login, PortHound also looks inside the machine: missing updates, weak settings,
installed programs and Active Directory problems. It only reads. It changes nothing.

## 1. Get the update data

Do this once for each kind of system you have, and again every week or so:

```bash
porthound db update --system debian:12 --system ubuntu:24.04 --system windows
```

Known systems: `debian`, `ubuntu`, `rhel`, `rocky`, `almalinux`, `alpine`,
`opensuse-leap` (each with a version) and `windows`. Ubuntu downloads about 1 GB, and
Windows takes several minutes.

Your list of installed software never leaves your machine. PortHound downloads the whole
data set and compares it locally.

## 2. Write a credentials file

```yaml
- hosts: [10.0.0.0/24, "*.corp.local"]     # where this login may be used
  ssh:
    user: scan
    key: /home/me/.ssh/scan_key            # or password_env / password_file / password
  windows:
    user: 'CORP\scan'
    password_env: SCAN_PASSWORD            # read from this environment variable
```

A file with a `password:` in it must be readable only by you (`chmod 600`).
The first entry that fits a host is used.

## 3. Scan

```bash
porthound scan -i ports.txt --credentials creds.yaml
```

## What each login needs

| System | Port | Account |
|---|---|---|
| Linux | SSH | Any normal user. Root adds a few checks. |
| Windows | 445, or SSH | A local administrator. The Remote Registry service must be able to start. |
| Active Directory | 636, or 389 with StartTLS | Any domain user |

## How logins are protected

- A login is sent only to hosts listed beside it.
- A wrong password cannot lock a Windows account through repeated tries. The first machine
  is tried alone. If it refuses the login, PortHound does not send that login again in the
  same scan.
- For an account that exists separately on each machine, write `.\name`. It is tried once on
  every machine.
- An SSH login is tried once per SSH port.
- An SSH login is sent only if the host key is in `known_hosts`. To skip that check, set
  `accept_new_host_key: true` for the entry. A changed key always stops the login.
- Windows and directory logins use NTLMv2, so the password itself is never sent. A fake
  server could still record the exchange and try to crack it. Use a long password.
- Passwords never appear in reports, messages or templates.

## Limits

- Windows servers that require SMB encryption are not supported yet.
- Not tested on real Windows yet, only on Samba.
- Kerberos-only domains (NTLM turned off) are not supported yet.
- Oracle Linux, SUSE Enterprise, Fedora, Amazon Linux and CentOS have no update data here.
  The report says so.
