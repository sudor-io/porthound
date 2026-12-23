//! Authenticated checks. Each login is tried exactly once per port, and only on hosts the
//! user listed for it. Everything here reads; nothing is written or changed.
use crate::{
    advisory::{self, Kind, Package},
    creds::Login,
    engine::Ctx,
    model::*,
    proto::{
        ldap, smb,
        winrpc::{self, Reg, Registry},
    },
};
use anyhow::{Context, Result, anyhow, bail};
use russh::{
    ChannelMsg, client,
    keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

pub type Notes = Vec<(&'static str, Outcome, Option<String>)>;

/// Returns None when no login applies to this port.
pub async fn run(c: &Ctx) -> Option<(Notes, Vec<Finding>)> {
    let (s, o) = (c.service(), &c.opts.creds);
    let (h, ip) = (&c.t.host, c.t.ip);
    let mut out = (vec![], vec![]);
    let r = match s.name.as_str() {
        "ssh" => ssh(c, o.ssh(h, ip)?, &mut out).await,
        // Port 139 offers the same service. A second login there would add nothing.
        "smb" if c.t.port != 139 => windows(c, o.windows(h, ip)?, &mut out).await,
        "ldap"
            if !matches!(c.t.port, 3268 | 3269)
                && c.facts().get("ldap.active_directory") == Some(&json!(true)) =>
        {
            let l = o.windows(h, ip)?;
            // Two LDAP ports would mean two logins and double findings. Prefer the TLS port.
            if !s.tls && c.net.in_scope(ip, 636) {
                return None;
            }
            if !s.tls && c.facts().get("tls.offered") != Some(&json!(true)) {
                Err(anyhow!(
                    "LDAP login needs TLS, so that it cannot be captured; none is offered on this port"
                ))
            } else {
                directory(c, l).await
            }
        }
        _ => return None,
    };
    match r {
        Ok(()) => out.0.push(("login", Outcome::Clear, None)),
        Err(e) => {
            c.set("login.failed", true);
            out.0
                .push(("login", Outcome::Unknown, Some(format!("{e:#}"))));
        }
    }
    Some(out)
}

// ---- SSH ----

struct Verify {
    host: String,
    ip: String,
    port: u16,
    files: Vec<PathBuf>,
    accept_new: bool,
    problem: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Verify {
    type Error = russh::Error;
    async fn check_server_key(&mut self, k: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = k else {
            *self.problem.lock().unwrap() =
                Some("the server uses an SSH certificate, which cannot be verified yet".into());
            return Ok(false);
        };
        for f in self.files.iter().filter(|f| f.exists()) {
            for h in [&self.host, &self.ip] {
                match russh::keys::known_hosts::check_known_hosts_path(h, self.port, key, f) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(_) => {
                        *self.problem.lock().unwrap() = Some(format!(
                            "the SSH host key differs from the one in {}. The login was not sent",
                            f.display()
                        ));
                        return Ok(false);
                    }
                }
            }
        }
        if !self.accept_new {
            *self.problem.lock().unwrap() = Some("the SSH host key is not known. The login was not sent. Connect once with ssh, or set accept_new_host_key: true".into());
        }
        Ok(self.accept_new)
    }
}

struct Shell(client::Handle<Verify>);

impl Shell {
    async fn exec(&self, cmd: &str, limit: Duration) -> Result<String> {
        let mut ch = self.0.channel_open_session().await?;
        ch.exec(true, cmd).await?;
        let mut out = vec![];
        let done = tokio::time::timeout(limit, async {
            while let Some(m) = ch.wait().await {
                if let ChannelMsg::Data { data } = m {
                    out.extend_from_slice(&data);
                    if out.len() > 16 << 20 {
                        break;
                    }
                }
            }
        })
        .await;
        done.map_err(|_| anyhow!("the host took too long to answer"))?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

async fn connect(c: &Ctx, l: &Login) -> Result<(Shell, crate::net::Permits)> {
    let (s, permits) = c.conn().await?.into_parts();
    let problem = Arc::new(Mutex::new(None));
    let v = Verify {
        host: c.t.host.clone(),
        ip: c.t.ip.to_string(),
        port: c.t.port,
        files: c.opts.known_hosts.clone(),
        accept_new: l.accept_new_host_key,
        problem: problem.clone(),
    };
    let key = match &l.key {
        Some(p) => Some(
            russh::keys::load_secret_key(p, l.password.as_ref().map(|s| s.get()))
                .map_err(|e| anyhow!("private key {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let work = async {
        let mut h = client::connect_stream(Arc::new(client::Config::default()), s, v).await?;
        let r = match (key, &l.password) {
            (Some(k), _) => {
                let hash = h.best_supported_rsa_hash().await?.flatten();
                h.authenticate_publickey(&l.user, PrivateKeyWithHashAlg::new(Arc::new(k), hash))
                    .await?
            }
            (None, Some(p)) => h.authenticate_password(&l.user, p.get()).await?,
            (None, None) => return Ok((h, false)),
        };
        Ok::<_, russh::Error>((h, matches!(r, client::AuthResult::Success)))
    };
    let r = tokio::time::timeout(c.net.timeout() * 6, work)
        .await
        .context("SSH login timed out")?;
    if let Some(p) = problem.lock().unwrap().take() {
        bail!(p);
    }
    let (h, good) = r.context("SSH login")?;
    if !good {
        bail!(
            "the SSH server refused the login for user '{}'",
            clean(&l.user, 60)
        );
    }
    Ok((Shell(h), permits))
}

async fn ssh(c: &Ctx, l: &Login, out: &mut (Notes, Vec<Finding>)) -> Result<()> {
    let (sh, _permits) = connect(c, l).await?;
    let t = sh
        .exec(include_str!("../data/linux.sh"), Duration::from_secs(120))
        .await?;
    let mut parts = sections(&t);
    if parts.contains_key("end") {
        c.set("login.kind", "linux");
        linux(c, &mut parts, out);
        return Ok(());
    }
    // Windows with OpenSSH.
    let t = sh.exec(&powershell(), Duration::from_secs(120)).await?;
    let v: serde_json::Value = serde_json::from_str(t.trim().trim_start_matches('\u{feff}'))
        .map_err(|_| {
            anyhow!("logged in, but this system is neither Linux nor Windows with PowerShell")
        })?;
    let mut w = Win::default();
    for (path, name, _) in WIN_VALUES {
        w.values.insert(
            format!("{path}|{name}"),
            match &v["v"][format!("{path}|{name}")] {
                serde_json::Value::String(s) => Some(Reg::Text(clean(s, 300))),
                serde_json::Value::Number(n) => n.as_u64().map(|n| Reg::Number(n as u32)),
                _ => None,
            },
        );
    }
    for a in v["a"].as_array().into_iter().flatten() {
        if let (Some(n), Some(x)) = (a["DisplayName"].as_str(), a["DisplayVersion"].as_str()) {
            w.apps.push((clean(n, 200), clean(x, 80)));
        }
    }
    w.store(c, out);
    Ok(())
}

fn sections(t: &str) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut now = None;
    for l in t.lines() {
        if let Some(n) = l.strip_prefix("@@") {
            now = Some(n.trim().to_string());
            m.entry(n.trim().to_string()).or_default();
        } else if let Some(n) = &now {
            m.get_mut(n).unwrap().push(l.to_string());
        }
    }
    m
}

// ---- Linux ----

fn deb(l: &[String], kernel: &str) -> Vec<Package> {
    l.iter()
        .filter_map(|x| {
            let f: Vec<&str> = x.split('\t').collect();
            let &[st, name, version, source, source_version] = f.as_slice() else {
                return None;
            };
            // "ii" is installed. Removed packages can leave a record behind.
            if !st.starts_with("ii") && !st.starts_with("hi") {
                return None;
            }
            let mut p = Package {
                name: name.into(),
                version: version.into(),
                source: source.into(),
                source_version: source_version.into(),
            };
            if source == "linux"
                || source.starts_with("linux-")
                    && (name.starts_with("linux-image")
                        || name.starts_with("linux-modules")
                        || name.starts_with("linux-headers")
                        || source.contains("signed"))
            {
                // Old kernels stay installed. Only the one that runs matters.
                if !name.starts_with("linux-image-") || !name.ends_with(kernel) {
                    return None;
                }
                // The signed copy has its own source name. Advisories use the real one.
                p.source = if source.starts_with("linux-signed-amd64")
                    || source.starts_with("linux-signed-arm64")
                {
                    "linux".into()
                } else {
                    source.replace("-signed", "")
                };
                p.source_version = version.into();
            }
            Some(p)
        })
        .collect()
}

fn rpm(l: &[String], kernel: &str) -> Vec<Package> {
    l.iter()
        .filter_map(|x| {
            let mut f = x.split('\t');
            let (name, version) = (f.next()?, f.next()?);
            let k =
                name == "kernel" || name.starts_with("kernel-") || name.starts_with("kernel-rt");
            if name == "gpg-pubkey" || (k && !kernel.starts_with(version.split_once(':')?.1)) {
                return None;
            }
            // Advisories often name only the main package. A sub-package with the same version
            // was built from it, so the same fix applies.
            let source = f
                .nth(1)
                .and_then(|s| {
                    s.strip_suffix(".src.rpm")?
                        .strip_suffix(version.split_once(':')?.1)?
                        .strip_suffix('-')
                })
                .unwrap_or(name);
            Some(Package {
                name: name.into(),
                version: version.into(),
                source: source.into(),
                source_version: version.into(),
            })
        })
        .collect()
}

fn apk(l: &[String]) -> Vec<Package> {
    let mut out = vec![];
    for b in l.split(|x| x.is_empty()) {
        let g = |k: &str| b.iter().find_map(|x| x.strip_prefix(k)).map(String::from);
        if let (Some(n), Some(v)) = (g("P:"), g("V:")) {
            out.push(Package {
                source: g("o:").unwrap_or(n.clone()),
                name: n,
                source_version: v.clone(),
                version: v,
            });
        }
    }
    out
}

fn linux(c: &Ctx, m: &mut BTreeMap<String, Vec<String>>, out: &mut (Notes, Vec<Finding>)) {
    let mut take = |k: &str| m.remove(k).unwrap_or_default();
    let line = |v: Vec<String>| {
        v.into_iter()
            .next()
            .map(|x| clean(&x, 200))
            .unwrap_or_default()
    };
    let mut os: BTreeMap<String, String> = BTreeMap::new();
    for l in take("os") {
        if let Some((k, v)) = l.split_once('=') {
            os.entry(k.into())
                .or_insert_with(|| clean(v.trim_matches(['"', '\'']), 120));
        }
    }
    let kernel = line(take("kernel"));
    c.set("linux.kernel", kernel.clone());
    c.set("linux.root_login", line(take("uid")) == "0");
    let get = |k: &str| os.get(k).cloned().unwrap_or_default();
    let name = Some(get("PRETTY_NAME"))
        .filter(|x| !x.is_empty())
        .unwrap_or("Linux".into());
    c.set("linux.name", name.clone());
    c.update(|s| s.os = Some(name.clone()));

    let (d, r, a) = (take("deb"), take("rpm"), take("apk"));
    let (kind, pk) = if !d.is_empty() {
        (Kind::Deb, deb(&d, &kernel))
    } else if !r.is_empty() {
        (Kind::Rpm, rpm(&r, &kernel))
    } else {
        (Kind::Apk, apk(&a))
    };
    c.set("linux.package_count", pk.len());
    // Kernels: is a newer one installed than the one that runs?
    let images: Vec<String> = d
        .iter()
        .chain(&r)
        .filter_map(|x| {
            let f: Vec<&str> = x.split('\t').collect();
            match kind {
                Kind::Deb => (f.first()?.starts_with("ii")
                    && f.get(1)?.starts_with("linux-image-")
                    && f[1].as_bytes().get(12)?.is_ascii_digit())
                .then(|| f[1][12..].to_string()),
                _ => matches!(*f.first()?, "kernel" | "kernel-core").then(|| {
                    format!(
                        "{}.{}",
                        f.get(1).and_then(|v| v.split_once(':')).map_or("", |v| v.1),
                        f.get(2).unwrap_or(&"")
                    )
                }),
            }
        })
        .collect();
    // Containers have no kernel package. The host's kernel is not theirs to update.
    if images.is_empty() {
        c.set("linux.newer_kernel_waiting", false);
    } else if images.contains(&kernel) {
        c.set(
            "linux.newer_kernel_waiting",
            images
                .iter()
                .any(|i| advisory::compare(Kind::Deb, i, &kernel).is_gt()),
        );
    }
    c.set("linux.reboot_required", !take("reboot").is_empty());

    match advisory::system_id(&get("ID"), &get("VERSION_ID")) {
        None => out.0.push((
            "missing-updates",
            Outcome::Unknown,
            Some(format!("could not tell the version of {name}")),
        )),
        Some((id, k)) => {
            c.set("linux.system", id.clone());
            let (n, v) = id.split_once(':').unwrap();
            if let Some((date, over)) = advisory::end_of_life(n, v) {
                c.set("os.end_of_updates", date);
                c.set("os.unsupported", over);
            }
            updates(c, &id, k, kind, &pk, out);
        }
    }

    let sshd = take("sshd");
    if !sshd.is_empty() {
        // The first value wins in sshd. Settings inside Match blocks are for some users only.
        let get = |k: &str| {
            sshd.iter()
                .map(|l| l.trim())
                .take_while(|l| !l.to_lowercase().starts_with("match "))
                .find_map(|l| {
                    let (a, b) = l.split_once(char::is_whitespace)?;
                    a.eq_ignore_ascii_case(k).then(|| b.trim().to_lowercase())
                })
        };
        c.set(
            "linux.sshd_root_login",
            get("permitrootlogin").unwrap_or("prohibit-password".into()),
        );
        c.set(
            "linux.sshd_empty_passwords",
            get("permitemptypasswords").as_deref() == Some("yes"),
        );
    }
    c.set(
        "linux.uid0_users",
        take("uid0")
            .iter()
            .map(|x| clean(x, 60))
            .collect::<Vec<_>>(),
    );
    for l in take("sysctl") {
        if let Some((k, v)) = l.split_once(' ') {
            c.opt(
                &format!("linux.sysctl.{}", k.replace('/', ".")),
                v.trim().parse::<i64>().ok(),
            );
        }
    }
    let mut loose = vec![];
    for l in take("modes") {
        let f: Vec<&str> = l.splitn(4, ' ').collect();
        let (Some(m), Some(p)) = (
            f.first().and_then(|m| u32::from_str_radix(m, 8).ok()),
            f.get(3),
        ) else {
            continue;
        };
        let secret = p.ends_with("shadow") || p.ends_with("sudoers");
        if m & 0o002 != 0
            || (secret && m & 0o004 != 0)
            || (p.ends_with("docker.sock") && m & 0o006 != 0)
        {
            loose.push(format!("{} (mode {m:o})", clean(p, 100)));
        }
    }
    loose.extend(
        take("cron")
            .iter()
            .map(|p| format!("{} (writable by everyone)", clean(p, 200))),
    );
    c.set("linux.loose_files", loose);
    let np = take("nopasswd");
    if np.first().is_some_and(|x| x == "#readable") {
        c.opt(
            "linux.sudo_nopasswd_rules",
            np.get(1).and_then(|n| n.trim().parse::<u32>().ok()),
        );
    }
    let open: std::collections::BTreeSet<String> = take("listen")
        .iter()
        .map(|x| clean(x, 80))
        .filter(|x| !x.starts_with("127.") && !x.starts_with("[::1]") && !x.is_empty())
        .collect();
    c.set("linux.listening", open);
}

fn updates(
    c: &Ctx,
    id: &str,
    known: Option<Kind>,
    kind: Kind,
    pk: &[Package],
    out: &mut (Notes, Vec<Finding>),
) {
    let note = |o, r: String| ("missing-updates", o, Some(r));
    if known.is_none() {
        return out.0.push(note(
            Outcome::Unknown,
            format!("PortHound has no advisory source for {id}"),
        ));
    }
    if pk.is_empty() {
        return out.0.push(note(
            Outcome::Unknown,
            "no package list could be read".into(),
        ));
    }
    match c.opts.advisories.get(id) {
        Err(e) => out.0.push(note(Outcome::Unknown, format!("{e:#}"))),
        Ok(None) => out.0.push(note(
            Outcome::Skipped,
            format!("no advisory data for {id}; run 'porthound db update --system {id}'"),
        )),
        Ok(Some(s)) => {
            let (l, open) = advisory::missing(&s, kind, pk);
            c.set("linux.missing_updates", l.len());
            c.set("linux.flaws_without_update", open);
            out.0.push((
                "missing-updates",
                if l.is_empty() {
                    Outcome::Clear
                } else {
                    Outcome::Found
                },
                None,
            ));
            out.1.extend(advisory::package_findings(&s, &c.t, "ssh", l));
        }
    }
}

// ---- Windows ----

const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const UNINSTALL: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];

/// (key, value, fact). A setting that is absent uses the default Windows documents.
const WIN_VALUES: &[(&str, &str, &str)] = &[
    (NT, "ProductName", ""),
    (NT, "CurrentBuild", ""),
    (NT, "UBR", ""),
    (NT, "InstallationType", ""),
    (NT, "DisplayVersion", ""),
    (LSA, "RunAsPPL", "lsa_protection"),
    (LSA, "LmCompatibilityLevel", "lm_level"),
    (LSA, "NoLMHash", "no_lm_hash"),
    (LSA, "RestrictAnonymous", "restrict_anonymous"),
    (
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
        "smb1",
    ),
    (
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential",
        "wdigest",
    ),
    (
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "AutoAdminLogon",
        "auto_logon",
    ),
    (POLICY, "EnableLUA", "uac"),
    (
        POLICY,
        "LocalAccountTokenFilterPolicy",
        "remote_local_admin",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows\Installer",
        "AlwaysInstallElevated",
        "install_elevated",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
        "llmnr",
    ),
    (
        r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
        "RestrictDriverInstallationToAdministrators",
        "printer_driver_admin_only",
    ),
];

fn powershell() -> String {
    let mut s = String::from("$ErrorActionPreference='SilentlyContinue';$v=@{};");
    for (p, n, _) in WIN_VALUES {
        s += &format!("$v['{p}|{n}']=(Get-ItemProperty -Path 'HKLM:\\{p}').'{n}';");
    }
    s += &format!(
        "$a=Get-ItemProperty 'HKLM:\\{}\\*','HKLM:\\{}\\*'|Where-Object DisplayVersion|Select-Object DisplayName,DisplayVersion;",
        UNINSTALL[0], UNINSTALL[1]
    );
    s += "@{v=$v;a=@($a)}|ConvertTo-Json -Depth 4 -Compress";
    use base64::Engine;
    format!(
        "powershell -NoProfile -NonInteractive -EncodedCommand {}",
        base64::engine::general_purpose::STANDARD.encode(crate::proto::utf16(&s))
    )
}

#[derive(Default)]
struct Win {
    values: BTreeMap<String, Option<Reg>>,
    apps: Vec<(String, String)>,
}

async fn windows(c: &Ctx, l: &Login, out: &mut (Notes, Vec<Finding>)) -> Result<()> {
    let mut s = l.attempt(smb::login(c, l)).await?;
    // Rights differ, so a refusal here does not stop the rest.
    match winrpc::accounts(&mut s, &c.t.ip.to_string()).await {
        Ok(a) => {
            c.set("windows.user_count", a.users);
            a.store(c);
        }
        Err(e) => out
            .0
            .push(("login:accounts", Outcome::Unknown, Some(format!("{e:#}")))),
    }
    let mut w = Win::default();
    let mut r = Registry::open(&mut s).await?;
    let mut last: Option<(&str, Option<Vec<u8>>)> = None;
    for (path, name, _) in WIN_VALUES {
        if last.as_ref().is_none_or(|l| l.0 != *path) {
            last = Some((path, r.key(path).await?));
        }
        let v = match &last.as_ref().unwrap().1 {
            Some(k) => r.value(k, name).await?,
            None => None,
        };
        w.values.insert(format!("{path}|{name}"), v);
    }
    for u in UNINSTALL {
        let Some(k) = r.key(u).await? else { continue };
        for n in r.keys(&k).await? {
            let Ok(Some(k)) = r.key(&format!("{u}\\{n}")).await else {
                continue;
            };
            if let (Ok(Some(Reg::Text(n))), Ok(Some(Reg::Text(v)))) = (
                r.value(&k, "DisplayName").await,
                r.value(&k, "DisplayVersion").await,
            ) {
                w.apps.push((n, v));
            }
            r.close(&k).await;
        }
    }
    w.store(c, out);
    Ok(())
}

impl Win {
    fn store(self, c: &Ctx, out: &mut (Notes, Vec<Finding>)) {
        let text = |k: &str, n: &str| match self.values.get(&format!("{k}|{n}")) {
            Some(Some(Reg::Text(t))) => Some(t.clone()),
            Some(Some(Reg::Number(n))) => Some(n.to_string()),
            _ => None,
        };
        let build = text(NT, "CurrentBuild");
        if build.is_none() {
            // Samba answers like Windows, but its registry is nearly empty. Settings that are
            // missing there say nothing.
            return out.0.push((
                "missing-windows-updates",
                Outcome::Unknown,
                Some("the registry has no Windows version, so this is probably Samba".into()),
            ));
        }
        c.set("login.kind", "windows");
        for (p, n, fact) in WIN_VALUES.iter().filter(|v| !v.2.is_empty()) {
            // -1 means "not set".
            c.set(
                &format!("windows.setting.{fact}"),
                text(p, n)
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .unwrap_or(-1),
            );
        }
        let server = text(NT, "InstallationType")
            .map(|t| t.contains("Server"))
            .or(text(NT, "ProductName").map(|n| n.contains("Server")))
            .unwrap_or(false);
        let mut name = text(NT, "ProductName").unwrap_or("Windows".into());
        // Windows 11 still calls itself Windows 10 here.
        if !server
            && build
                .as_ref()
                .and_then(|b| b.parse::<u32>().ok())
                .is_some_and(|b| b >= 22000)
        {
            name = name.replace("Windows 10", "Windows 11");
        }
        c.set("windows.product", name.clone());
        c.update(|s| s.os = Some(name.clone()));
        c.opt("windows.build", build.clone());
        let service = c.service().name;
        if let Some(b) = &build {
            if let Some((d, over)) = advisory::end_of_life(
                if server {
                    "windows-server"
                } else {
                    "windows-client"
                },
                b,
            ) {
                c.set("os.end_of_updates", d);
                c.set("os.unsupported", over);
            }
        }
        let n = |o, r: &str| ("missing-windows-updates", o, Some(r.to_string()));
        match (build, text(NT, "UBR").and_then(|u| u.parse::<u32>().ok())) {
            (Some(b), Some(u)) => {
                c.set("windows.revision", u);
                match c.opts.advisories.get("windows") {
                    Err(e) => out.0.push(n(Outcome::Unknown, &format!("{e:#}"))),
                    Ok(None) => out.0.push(n(
                        Outcome::Skipped,
                        "no Windows update data; run 'porthound db update --system windows'",
                    )),
                    Ok(Some(s)) => {
                        match advisory::windows_finding(&s, &c.t, &service, &name, server, &b, u) {
                            None => out.0.push(n(
                                Outcome::Unknown,
                                &format!("Microsoft's data has no updates for build {b}"),
                            )),
                            Some(None) => {
                                out.0
                                    .push(("missing-windows-updates", Outcome::Clear, None))
                            }
                            Some(Some(f)) => {
                                out.0
                                    .push(("missing-windows-updates", Outcome::Found, None));
                                out.1.push(f);
                            }
                        }
                    }
                }
            }
            _ => out.0.push(n(
                Outcome::Unknown,
                "the registry did not give a build and revision number",
            )),
        }
        c.set("windows.program_count", self.apps.len());
        c.set(
            "windows.programs",
            self.apps
                .iter()
                .map(|(n, v)| format!("{n} {v}"))
                .take(500)
                .collect::<Vec<_>>(),
        );
        *c.apps.lock().unwrap() = self.apps;
    }
}

// ---- Active Directory ----

async fn directory(c: &Ctx, l: &Login) -> Result<()> {
    let mut d = l
        .attempt(async {
            let mut k = c.raw().await?;
            if !c.service().tls {
                ldap::starttls(&mut k).await?;
            }
            let mut d = ldap::Ldap::new(k.tls(&c.t.host).await?);
            d.login(l).await?;
            Ok(d)
        })
        .await?;
    c.set("login.kind", "domain");
    let f = c.facts();
    let base = f
        .get("ldap.default_naming_context")
        .and_then(|v| v.as_str())
        .context("no directory base")?
        .to_string();
    let num = |e: &ldap::Entry, k: &str| e.1.get(k).and_then(|v| v.first()?.parse::<i64>().ok());

    let (_, e) = d
        .search(
            &base,
            0,
            &ldap::filter("(objectClass=*)")?,
            &[
                "ms-DS-MachineAccountQuota",
                "minPwdLength",
                "lockoutThreshold",
                "pwdProperties",
            ],
            1,
        )
        .await?;
    if let Some(e) = e.first() {
        c.opt(
            "ad.machine_account_quota",
            num(e, "ms-ds-machineaccountquota"),
        );
        c.opt("ad.min_password_length", num(e, "minpwdlength"));
        c.opt("ad.lockout_threshold", num(e, "lockoutthreshold"));
        c.opt(
            "ad.password_complexity",
            num(e, "pwdproperties").map(|p| p & 1 != 0),
        );
    }
    // Account flags are bits, which need Microsoft's matching rule. Disabled accounts are left out.
    let flag = |bit: u32| ldap::bit("userAccountControl", bit);
    let on = || ldap::not(flag(2));
    let person = || ldap::filter("(objectCategory=person)");
    for (fact, q) in [
        (
            "ad.no_preauth_accounts",
            ldap::and(&[person()?, flag(0x40_0000), on()]),
        ),
        (
            "ad.accounts_with_service_name",
            ldap::and(&[
                person()?,
                ldap::filter("(servicePrincipalName=*)")?,
                on(),
                ldap::not(ldap::filter("(sAMAccountName=krbtgt)")?),
            ]),
        ),
        (
            "ad.password_not_required",
            ldap::and(&[person()?, flag(0x20), on()]),
        ),
        (
            "ad.password_never_expires",
            ldap::and(&[person()?, flag(0x1_0000), on()]),
        ),
        (
            "ad.reversible_passwords",
            ldap::and(&[person()?, flag(0x80), on()]),
        ),
        // Domain controllers always have this, so they do not count.
        (
            "ad.unconstrained_delegation",
            ldap::and(&[
                flag(0x8_0000),
                on(),
                ldap::not(ldap::filter("(primaryGroupID=516)")?),
                ldap::not(ldap::filter("(primaryGroupID=521)")?),
            ]),
        ),
        (
            "ad.domain_admins",
            ldap::and(&[
                person()?,
                ldap::filter(&format!("(memberOf=CN=Domain Admins,CN=Users,{base})"))?,
                on(),
            ]),
        ),
    ] {
        let (code, e) = d.search(&base, 2, &q, &["1.1"], 1000).await?;
        // 0: complete. 4: stopped at the limit, so the number is "at least".
        if code == 0 || code == 4 {
            c.set(fact, e.len());
        }
    }
    let (_, e) = d
        .search(
            &base,
            2,
            &ldap::filter("(sAMAccountName=krbtgt)")?,
            &["pwdLastSet"],
            1,
        )
        .await?;
    if let Some(t) = e
        .first()
        .and_then(|e| num(e, "pwdlastset"))
        .and_then(|t| crate::proto::filetime(t as u64))
    {
        c.set(
            "ad.krbtgt_password_age_days",
            now().saturating_sub(t) / 86400,
        );
    }
    // Certificate templates that let the requester choose another user's name.
    let conf = format!("CN=Public Key Services,CN=Services,CN=Configuration,{base}");
    let (code, e) = d
        .search(
            &format!("CN=Certificate Templates,{conf}"),
            1,
            &ldap::filter("(objectClass=pKICertificateTemplate)")?,
            &[
                "cn",
                "msPKI-Certificate-Name-Flag",
                "msPKI-Enrollment-Flag",
                "msPKI-RA-Signature",
                "pKIExtendedKeyUsage",
            ],
            500,
        )
        .await?;
    if code == 0 {
        let (_, ca) = d
            .search(
                &format!("CN=Enrollment Services,{conf}"),
                1,
                &ldap::filter("(objectClass=pKIEnrollmentService)")?,
                &["certificateTemplates"],
                50,
            )
            .await?;
        let live: Vec<&String> = ca
            .iter()
            .flat_map(|e| e.1.get("certificatetemplates").into_iter().flatten())
            .collect();
        let bad: Vec<String> = e
            .iter()
            .filter(|e| {
                let eku = e.1.get("pkiextendedkeyusage").cloned().unwrap_or_default();
                num(e, "mspki-certificate-name-flag").unwrap_or(0) & 1 != 0
                    && num(e, "mspki-enrollment-flag").unwrap_or(0) & 2 == 0
                    && num(e, "mspki-ra-signature").unwrap_or(0) == 0
                    && (eku.is_empty()
                        || eku.iter().any(|x| {
                            [
                                "1.3.6.1.5.5.7.3.2",
                                "1.3.6.1.4.1.311.20.2.2",
                                "1.3.6.1.5.2.3.4",
                                "2.5.29.37.0",
                            ]
                            .contains(&x.as_str())
                        }))
            })
            .filter_map(|e| e.1.get("cn")?.first().cloned())
            .filter(|n| live.contains(&n))
            .collect();
        c.set("ad.risky_certificate_templates", bad);
    } else if code == 32 {
        c.set("ad.risky_certificate_templates", Vec::<String>::new()); // no certificate service
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_facts() {
        let t = Target {
            host: "h".into(),
            ip: "127.0.0.1".parse().unwrap(),
            port: 445,
            proto: Proto::Tcp,
        };
        let run = |v: &[(&str, &str, Reg)]| {
            let c = Ctx::new(
                Arc::new(crate::net::Net::new(&[], Duration::from_secs(1), 1, 1)),
                t.clone(),
                Default::default(),
                Default::default(),
            );
            let mut o = (vec![], vec![]);
            Win {
                values: v
                    .iter()
                    .map(|(p, n, r)| (format!("{p}|{n}"), Some(r.clone())))
                    .collect(),
                apps: vec![],
            }
            .store(&c, &mut o);
            (c.facts(), o.0)
        };
        let (f, n) = run(&[
            (NT, "ProductName", Reg::Text("Windows 10 Pro".into())),
            (NT, "CurrentBuild", Reg::Text("19045".into())),
            (NT, "UBR", Reg::Number(1)),
            (POLICY, "EnableLUA", Reg::Number(0)),
        ]);
        assert_eq!(
            (
                &f["os.unsupported"],
                &f["windows.setting.uac"],
                &f["windows.setting.wdigest"]
            ),
            (&json!(true), &json!(0), &json!(-1))
        );
        assert_eq!(
            n[0].1,
            Outcome::Skipped,
            "no data is not the same as up to date"
        );
        let (f, n) = run(&[]);
        assert!(
            !f.keys().any(|k| k.starts_with("windows.setting")) && n[0].1 == Outcome::Unknown,
            "Samba"
        );
    }
    #[test]
    fn package_lists() {
        let v = |s: &str| s.lines().map(String::from).collect::<Vec<_>>();
        let d = deb(
            &v(
                "ii \tlibssl3\t3.0.1-1\topenssl\t3.0.1-1\nrc \told\t1\told\t1\nii \tlinux-image-6.1.0-9-amd64\t6.1.27-1\tlinux-signed-amd64\t6.1.27+1\nii \tlinux-image-6.1.0-8-amd64\t6.1.25-1\tlinux-signed-amd64\t6.1.25+1\nii \tlinux-libc-dev\t6.1.99-1\tlinux\t6.1.99-1",
            ),
            "6.1.0-9-amd64",
        );
        assert_eq!(
            d.iter()
                .map(|p| format!("{} {}", p.source, p.source_version))
                .collect::<Vec<_>>(),
            ["openssl 3.0.1-1", "linux 6.1.27-1"]
        );
        let r = rpm(
            &v(
                "xz-libs\t0:5.2.5-8.el9\tx86_64\txz-5.2.5-8.el9.src.rpm\nkernel-core\t0:5.14.0-1.el9\tx86_64\nkernel-core\t0:5.14.0-2.el9\tx86_64\ngpg-pubkey\t0:1-1\t(none)",
            ),
            "5.14.0-2.el9.x86_64",
        );
        assert_eq!((r.len(), r[0].source.as_str()), (2, "xz"));
        assert_eq!(r[1].version, "0:5.14.0-2.el9");
        let a = apk(&v(
            "P:libcrypto3\nV:3.1.4-r5\no:openssl\n\nP:musl\nV:1.2.4-r2\no:musl",
        ));
        assert_eq!((a.len(), a[0].source.as_str()), (2, "openssl"));
    }
}
