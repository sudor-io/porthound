#!/usr/bin/env python3
"""Scans the lab and compares the findings with the exact list expected.
Run lab/up.sh first. Uses the release build, or the program given as an argument."""
import json, subprocess, sys, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
exe = sys.argv[1] if len(sys.argv) > 1 else str(root / "target/release/porthound")
extra = sys.argv[2:]
SSHW = "ssh-weak-ciphers ssh-weak-host-keys ssh-weak-key-exchange ssh-weak-macs ssh-password-login"
SMBW = "smb-null-accounts smb-v1-enabled smb-signing-not-required smb-anonymous-shares windows-host-disclosure exposed-windows-service"
WANT = {
 "weak": {
  "21/tcp": "ftp-anonymous ftp-no-tls default-login", "22/tcp": SSHW + " default-login", "2222/tcp": "ssh-password-login",
  "25/tcp": "tls-legacy-version tls-certificate-expiring tls-certificate-self-signed",
  "53/tcp": "dns-open-recursion dns-zone-transfer", "53/udp": "dns-open-recursion", "80/tcp": "", "8081/tcp": "http-login-without-tls",
  "111/tcp": "exposed-file-service rpcbind-program-list", "139/tcp": SMBW, "445/tcp": SMBW,
  "161/udp": "exposed-management snmp-default-community", "389/tcp": "exposed-directory ldap-anonymous-read ldap-no-starttls",
  "443/tcp": "tls-certificate-short-key tls-certificate-weak-signature tls-legacy-version tls-weak-cipher tls-certificate-expiring tls-certificate-self-signed",
  "873/tcp": "exposed-file-service rsync-open-module", "1883/tcp": "mqtt-anonymous", "3306/tcp": "exposed-database mysql-no-tls",
  "3389/tcp": "exposed-remote-access rdp-nla-not-required rdp-standard-security",
  "5432/tcp": "exposed-database postgresql-no-password postgresql-no-tls", "5901/tcp": "exposed-remote-access vnc-no-auth",
  "6001/tcp": "exposed-remote-access x11-open-display", "6379/tcp": "exposed-database redis-no-auth",
  "11211/tcp": "exposed-database memcached-no-auth", "11211/udp": "memcached-udp-exposed",
  "6380/tcp": "exposed-database default-login", "1884/tcp": "default-login", "5902/tcp": "exposed-remote-access default-login vnc-weak-auth", "5433/tcp": "exposed-database default-login tls-certificate-self-signed"},
 "strict": {
  "21/tcp": "", "22/tcp": "", "53/tcp": "", "53/udp": "", "80/tcp": "", "111/tcp": "exposed-file-service rpcbind-program-list",
  "139/tcp": "exposed-windows-service smb-null-session windows-host-disclosure", "445/tcp": "exposed-windows-service smb-null-session windows-host-disclosure",
  "161/udp": "exposed-management", "389/tcp": "exposed-directory", "443/tcp": "", "873/tcp": "exposed-file-service", "1883/tcp": "",
  "3306/tcp": "exposed-database", "5432/tcp": "exposed-database", "6379/tcp": "exposed-database"},
 "dc": {
  "53/tcp": "", "53/udp": "", "88/tcp": "exposed-directory", "88/udp": "exposed-directory",
  "135/tcp": "exposed-windows-service msrpc-endpoint-list", "137/udp": "exposed-windows-service",
  "139/tcp": "exposed-windows-service smb-anonymous-shares smb-null-accounts windows-host-disclosure", "445/tcp": "exposed-windows-service smb-anonymous-shares smb-null-accounts windows-host-disclosure",
  "389/tcp": "exposed-directory tls-legacy-version", "636/tcp": "exposed-directory tls-legacy-version",
  "3268/tcp": "exposed-directory tls-legacy-version", "3269/tcp": "exposed-directory tls-legacy-version"},
 "mock-weak": {
  "23/tcp": "exposed-telnet telnet-cleartext", "623/udp": "exposed-management ipmi-anonymous ipmi-cipher-zero",
  "1433/tcp": "exposed-database mssql-encryption-not-required mssql-unsupported", "1521/tcp": "exposed-database",
  "2375/tcp": "docker-api-open exposed-management", "5900/tcp": "exposed-remote-access vnc-no-auth",
  "5985/tcp": "exposed-remote-access windows-host-disclosure winrm-basic-without-tls", "6000/tcp": "exposed-remote-access x11-open-display",
  "9200/tcp": "elasticsearch-no-auth exposed-database", "20048/tcp": "exposed-file-service nfs-world-export", "27017/tcp": "exposed-database mongodb-no-auth",
  "4444/tcp": "", "4445/tcp": "", "4446/tcp": ""},
 "mock-strict": {
  "23/tcp": "exposed-telnet telnet-cleartext", "623/udp": "exposed-management", "1433/tcp": "exposed-database", "1521/tcp": "exposed-database",
  "2375/tcp": "exposed-management", "5900/tcp": "exposed-remote-access", "5985/tcp": "exposed-remote-access windows-host-disclosure",
  "6000/tcp": "exposed-remote-access", "9200/tcp": "exposed-database", "20048/tcp": "exposed-file-service", "27017/tcp": "exposed-database",
  "4444/tcp": "", "4445/tcp": "", "4446/tcp": ""},
}
IGNORE = {"vulnerable-program", "cve-match", "version-disclosure"}  # these change when Debian updates a package
bad, targets, where = 0, [], {}
for c, ports in WANT.items():
    ip = subprocess.check_output(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "ph-" + c], text=True).strip()
    where[ip] = c
    targets += [f"{ip}:{p}" for p in ports]
r = json.loads(subprocess.check_output([exe, "scan", "-q", "-f", "json", "--external", "--intrusive", "--zone", "weak.lab", "-i", "-", *extra], input="\n".join(targets), text=True))
got = {}
for f in r["findings"]:
    if f.get("port") and f["check"] not in IGNORE:
        got.setdefault((where[f["ip"]], f"{f['port']}/{f['proto']}"), set()).add(f["check"])
for c, ports in WANT.items():
    for p, w in ports.items():
        w, g = set(w.split()), got.get((c, p), set())
        if w != g:
            bad += 1
            print(f"{c} {p}: missing {sorted(w - g)}, unexpected {sorted(g - w)}")
            print("   ", [x for q in r["ports"] if where[q["ip"]] == c and f"{q['port']}/{q['proto']}" == p for x in q["checks"] if x["outcome"] == "unknown"])
seen = [p["facts"].get("tls.versions") for p in r["ports"] if where[p["ip"]] == "strict" and p["port"] == 443]
if seen != [["TLS 1.2", "TLS 1.3"]]:
    bad += 1
    print(f"strict 443/tcp: TLS versions {seen}")
print(f"{len(targets)} ports, {bad} differences")

# ---- With logins ----
LOGIN = {
 ("weak", 22): "linux-extra-root-user linux-loose-file-rights",
 ("dc", 636): "ad-no-preauth-accounts ad-service-accounts ad-unconstrained-delegation ad-machine-quota ad-no-lockout ad-weak-password-rules",
 ("old-debian", 22): "missing-updates", ("old-rockylinux", 22): "missing-updates", ("old-alpine", 22): "missing-updates os-unsupported",
}
import tempfile, os
names, where = {}, {}
for c in {c for c, _ in LOGIN}:
    ip = subprocess.check_output(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "ph-" + c], text=True).strip()
    names[c], where[ip] = ip, c
with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:  # only we can read it
    f.write(f"""- hosts: [{names['dc']}]
  windows: {{ user: 'CORP\\Administrator', password: L4b-only-pass }}
- hosts: [{", ".join(names[c] for c in ("weak", "old-debian", "old-rockylinux", "old-alpine"))}]
  ssh: {{ user: scan, password: scan-lab-1, accept_new_host_key: true }}
""")
    f.flush()
    r = json.loads(subprocess.check_output([exe, "scan", "-q", "-f", "json", "--credentials", f.name, *[f"{names[c]}:{p}" for c, p in LOGIN]], text=True))
if "L4b-only-pass" in json.dumps(r) or "scan-lab-1" in json.dumps(r):
    bad += 1
    print("a password is in the report")
for (c, port), w in LOGIN.items():
    g = {f["check"] for f in r["findings"] if where.get(f.get("ip")) == c and f.get("port") == port}
    miss = set(w.split()) - g
    if miss:
        bad += 1
        print(f"login {c} {port}: missing {sorted(miss)}")
        print("   ", [x for q in r["ports"] if where[q["ip"]] == c and q["port"] == port for x in q["checks"] if x["outcome"] in ("unknown", "skipped")])
    if port == 22 and (extra := {x for x in g if x.startswith("linux-")} - set(w.split())):
        bad += 1
        print(f"login {c}: unexpected {sorted(extra)}")
print(f"logins: {len(LOGIN)} machines, {bad} differences in total")
sys.exit(bad > 0)
