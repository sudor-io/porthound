//! Runs the stages for every port: identify, TLS, service module, templates, CVEs.
use crate::{
    advisory,
    creds::Creds,
    defaults, identify, login,
    model::*,
    net::{Conn, Net},
    proto::{databases as db, dcerpc, files, http, infra, ldap, rdp, smb, ssh, text},
    template::Template,
    tlscheck,
    vulndb::VulnDb,
};
use anyhow::Result;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Default)]
pub struct Opts {
    pub intrusive: bool,
    /// Treat every target as reachable from the internet.
    pub external: bool,
    pub zones: Vec<String>,
    pub host_time: Duration,
    pub hosts_at_once: usize,
    pub ports_at_once: usize,
    pub creds: Creds,
    /// Files with SSH host keys we may trust with a login.
    pub known_hosts: Vec<std::path::PathBuf>,
    pub advisories: advisory::Store,
    /// Kerberos realm and user names to look up in it.
    pub realm: Option<String>,
    pub users: Vec<String>,
}

/// Everything a module needs for one port.
pub struct Ctx {
    pub net: Arc<Net>,
    pub t: Target,
    pub opts: Arc<Opts>,
    svc: Mutex<Service>,
    facts: Mutex<Facts>,
    /// Installed programs (name, version), read after a login.
    pub apps: Mutex<Vec<(String, String)>>,
    /// Domains that other ports on this host told us about.
    pub zones: Mutex<Vec<String>>,
}

impl Ctx {
    pub fn new(net: Arc<Net>, t: Target, opts: Arc<Opts>, s: Service) -> Self {
        Ctx {
            net,
            t,
            opts,
            svc: Mutex::new(s),
            facts: Default::default(),
            apps: Default::default(),
            zones: Default::default(),
        }
    }
    pub fn set(&self, k: &str, v: impl serde::Serialize) {
        self.facts
            .lock()
            .unwrap()
            .insert(k.into(), serde_json::to_value(v).unwrap_or(Value::Null));
    }
    /// Store a fact only when there is one. A missing fact means "unknown".
    pub fn opt(&self, k: &str, v: Option<impl serde::Serialize>) {
        if let Some(v) = v {
            self.set(k, v);
        }
    }
    pub fn service(&self) -> Service {
        self.svc.lock().unwrap().clone()
    }
    pub fn update(&self, f: impl FnOnce(&mut Service)) {
        f(&mut self.svc.lock().unwrap())
    }
    pub fn facts(&self) -> Facts {
        self.facts.lock().unwrap().clone()
    }
    pub async fn raw(&self) -> Result<Conn> {
        self.net.tcp(self.t.ip, self.t.port).await
    }
    pub async fn conn(&self) -> Result<Conn> {
        let c = self.raw().await?;
        if self.service().tls {
            c.tls(&self.t.host).await
        } else {
            Ok(c)
        }
    }
}

async fn module(c: &Ctx) -> Option<Result<()>> {
    Some(match c.service().name.as_str() {
        "ssh" => ssh::run(c).await,
        "ftp" => text::ftp(c).await,
        "smtp" => text::smtp(c).await,
        "imap" | "pop3" => text::mail(c).await,
        "vnc" => text::vnc(c).await,
        "smb" => smb::run(c).await,
        "ldap" => ldap::run(c).await,
        "rdp" => rdp::run(c).await,
        "msrpc" => dcerpc::run(c).await,
        "winrm" => http::winrm(c).await,
        "http" => http::run(c).await,
        "elasticsearch" => http::elasticsearch(c).await,
        "docker" => http::docker(c).await,
        "couchdb" => http::couchdb(c).await,
        "redis" => db::redis(c).await,
        "memcached" => db::memcached(c).await,
        "mysql" => db::mysql(c).await,
        "postgresql" => db::postgres(c).await,
        "mssql" => db::mssql(c).await,
        "mongodb" => db::mongodb(c).await,
        "rsync" => files::rsync(c).await,
        "rpcbind" => files::rpcbind(c).await,
        "nfs" => files::nfs(c).await,
        "mountd" => files::mountd(c).await,
        "dns" => infra::dns(c).await,
        "snmp" => infra::snmp(c).await,
        "ipmi" => infra::ipmi(c).await,
        "netbios" => infra::netbios(c).await,
        "kerberos" => infra::kerberos(c).await,
        "mqtt" => infra::mqtt(c).await,
        "x11" => infra::x11(c).await,
        _ => return None,
    })
}

/// Is this address reachable from the public internet?
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64)
                || (o[0] == 198 && o[1] & 0xfe == 18))
        }
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => is_public(IpAddr::V4(m)),
            None => v.segments()[0] & 0xe000 == 0x2000 && v.segments()[..2] != [0x2001, 0xdb8],
        },
    }
}

#[derive(Default)]
struct Slot {
    ctx: Option<Arc<Ctx>>,
    responded: bool,
    checks: Vec<CheckResult>,
    findings: Vec<Finding>,
    done: bool,
}

async fn port(
    net: Arc<Net>,
    t: Target,
    opts: Arc<Opts>,
    tpl: Arc<Vec<Template>>,
    db: Arc<Option<VulnDb>>,
    slot: Arc<Mutex<Slot>>,
    zones: Vec<String>,
) {
    let (responded, s) = identify::run(&net, &t).await;
    let c = Arc::new(Ctx::new(net, t, opts, s));
    *c.zones.lock().unwrap() = zones;
    {
        let mut l = slot.lock().unwrap();
        l.ctx = Some(c.clone());
        l.responded = responded;
    }
    let note = |check: &str, outcome, reason: Option<String>| {
        slot.lock().unwrap().checks.push(CheckResult {
            check: check.into(),
            outcome,
            reason: reason.map(|r| clean(&r, 300)),
        });
    };
    if !responded {
        let why = if c.t.proto == Proto::Udp && !identify::has_udp_probe(c.t.port) {
            "PortHound has no check for this UDP port yet"
        } else {
            "the port did not answer"
        };
        note("identify", Outcome::Unknown, Some(why.into()));
        slot.lock().unwrap().done = true;
        return;
    }
    c.set("net.public", c.opts.external || is_public(c.t.ip));
    if c.service().identified == Identified::Confirmed {
        if let Err(e) = tlscheck::run(&c).await {
            note("module:tls", Outcome::Unknown, Some(format!("{e:#}")));
        }
        let mut m = module(&c).await;
        // Busy services, and ones that start on demand, often answer the next time.
        for wait in [500, 2000] {
            if !matches!(m, Some(Err(_))) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(wait)).await;
            m = module(&c).await;
        }
        if let Some(Err(e)) = m {
            note(
                &format!("module:{}", c.service().name),
                Outcome::Unknown,
                Some(format!("{e:#}")),
            );
        }
        if c.opts.intrusive {
            if let Some(Err(e)) = defaults::run(&c).await {
                note(
                    "module:default-login",
                    Outcome::Unknown,
                    Some(format!("{e:#}")),
                );
            }
        }
        // Outside the retry above: a login is tried once, so accounts are not locked.
        if let Some((n, f)) = login::run(&c).await {
            n.into_iter().for_each(|(k, o, r)| note(k, o, r));
            slot.lock().unwrap().findings.extend(f);
        }
        let s = c.service();
        c.set("service.name", s.name.clone());
        c.set("service.tls", s.tls);
        c.opt("service.product", s.product.clone());
        // Empty means the service did not tell us, which is an answer in itself.
        c.set("service.version", s.version.clone().unwrap_or_default());
        c.opt("service.banner", s.banner.clone());
        let f = c.facts();
        let tls = f.get("tls.offered") == Some(&Value::Bool(true));
        let kind = f.get("login.kind").and_then(|v| v.as_str());
        for t in tpl.iter().filter(|t| t.applies(&s, tls, kind)) {
            let (r, f) = t.run(&c).await;
            note(&t.id, r.0, r.1);
            slot.lock().unwrap().findings.extend(f);
        }
        let apps = std::mem::take(&mut *c.apps.lock().unwrap());
        if !apps.is_empty() {
            match &*db {
                None => note(
                    "vulnerable-program",
                    Outcome::Skipped,
                    Some("no vulnerability database; run 'porthound db update'".into()),
                ),
                Some(d) => {
                    let f = d.programs(&c.t, &s, &apps, kind.is_some());
                    note(
                        "vulnerable-program",
                        if f.is_empty() {
                            Outcome::Clear
                        } else {
                            Outcome::Found
                        },
                        None,
                    );
                    slot.lock().unwrap().findings.extend(f);
                }
            }
        }
        match (&*db, &s.cpe, &s.version) {
            (_, None, _) | (_, _, None) => {}
            (None, ..) => note(
                "cve-match",
                Outcome::Skipped,
                Some("no vulnerability database; run 'porthound db update'".into()),
            ),
            (Some(d), Some(cpe), Some(v)) => match d.check(&c.t, &s, cpe, v) {
                None => note(
                    "cve-match",
                    Outcome::Unknown,
                    Some(format!(
                        "{cpe} is not in the vulnerability database; 'porthound db update' may add it"
                    )),
                ),
                Some(None) => note("cve-match", Outcome::Clear, None),
                Some(Some(f)) => {
                    note("cve-match", Outcome::Found, None);
                    slot.lock().unwrap().findings.push(f);
                }
            },
        }
    } else {
        note(
            "identify",
            Outcome::Unknown,
            Some("service not recognised; its name is a guess from the port number".into()),
        );
    }
    slot.lock().unwrap().done = true;
}

/// Ports that the RPC list shows, but that were not among the targets.
fn not_scanned(ports: &[PortResult]) -> Vec<String> {
    let mut out: BTreeMap<IpAddr, std::collections::BTreeSet<u64>> = BTreeMap::new();
    for p in ports {
        let l = p.facts.get("msrpc.tcp_ports").and_then(|v| v.as_array());
        for n in l.into_iter().flatten().filter_map(|n| n.as_u64()) {
            let given =
                |q: &PortResult| q.ip == p.ip && u64::from(q.port) == n && q.proto == Proto::Tcp;
            if !ports.iter().any(given) {
                out.entry(p.ip).or_default().insert(n);
            }
        }
    }
    out.into_iter()
        .map(|(ip, l)| {
            let l: Vec<_> = l.iter().map(u64::to_string).collect();
            format!(
                "{ip}: RPC also uses tcp {}, not in the list of ports to scan",
                l.join(", ")
            )
        })
        .collect()
}

fn domains(slots: &[Arc<Mutex<Slot>>]) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for s in slots {
        let Some(c) = s.lock().unwrap().ctx.clone() else {
            continue;
        };
        let f = c.facts();
        for k in ["windows.dns_domain", "windows.forest"] {
            out.extend(
                f.get(k)
                    .and_then(|v| v.as_str())
                    .map(str::to_lowercase)
                    .filter(|d| d.contains('.')),
            );
        }
    }
    out.into_iter().collect()
}

pub async fn scan(
    targets: Vec<Target>,
    net: Arc<Net>,
    opts: Arc<Opts>,
    tpl: Vec<Template>,
    db: Option<VulnDb>,
    mut notes: Vec<String>,
    progress: bool,
) -> Report {
    use futures::StreamExt;
    let started = now();
    let (tpl, db) = (Arc::new(tpl), Arc::new(db));
    let slots: Vec<(Target, Arc<Mutex<Slot>>)> = targets
        .into_iter()
        .map(|t| (t, Default::default()))
        .collect();
    let mut hosts: BTreeMap<(String, IpAddr), Vec<_>> = BTreeMap::new();
    for (t, s) in &slots {
        hosts
            .entry((t.host.clone(), t.ip))
            .or_default()
            .push((t.clone(), s.clone()));
    }
    let total = hosts.len();
    let late = Arc::new(Mutex::new(vec![]));
    let work = futures::stream::iter(hosts.into_iter().enumerate()).for_each_concurrent(
        opts.hosts_at_once.max(1),
        |(i, ((h, ip), ports))| {
            let (net, opts, tpl, db, late) = (
                net.clone(),
                opts.clone(),
                tpl.clone(),
                db.clone(),
                late.clone(),
            );
            async move {
                let n = ports.len();
                // DNS goes last, because the other ports tell us which domains to ask it for.
                let (dns, first): (Vec<_>, Vec<_>) =
                    ports.into_iter().partition(|(t, _)| t.port == 53);
                let wave = |l: Vec<(Target, Arc<Mutex<Slot>>)>, zones: Vec<String>| {
                    let (net, opts, tpl, db) = (&net, &opts, &tpl, &db);
                    futures::stream::iter(l).for_each_concurrent(
                        opts.ports_at_once.max(1),
                        move |(t, s)| {
                            port(
                                net.clone(),
                                t,
                                opts.clone(),
                                tpl.clone(),
                                db.clone(),
                                s,
                                zones.clone(),
                            )
                        },
                    )
                };
                let all = async {
                    let seen: Vec<_> = first.iter().map(|(_, s)| s.clone()).collect();
                    wave(first, vec![]).await;
                    wave(dns, domains(&seen)).await;
                };
                if tokio::time::timeout(opts.host_time, all).await.is_err() {
                    late.lock().unwrap().push(format!(
                        "{h} ({ip}): time limit reached, some checks did not run"
                    ));
                }
                if progress {
                    eprintln!("[{}/{total}] {h} ({ip}): {n} ports", i + 1);
                }
            }
        },
    );
    let mut complete = true;
    tokio::select! {
        _ = work => {}
        _ = tokio::signal::ctrl_c() => {
            complete = false;
            notes.push("stopped by the user before all checks ran".into());
        }
    }
    let late = std::mem::take(&mut *late.lock().unwrap());
    complete &= late.is_empty();
    notes.extend(late);

    let (mut ports, mut findings) = (vec![], vec![]);
    for (t, s) in slots {
        let mut s = s.lock().unwrap();
        findings.append(&mut s.findings);
        let mut checks = std::mem::take(&mut s.checks);
        if !s.done {
            checks.push(CheckResult {
                check: "scan".into(),
                outcome: Outcome::Unknown,
                reason: Some("stopped before it finished".into()),
            });
        }
        let (service, facts) = s
            .ctx
            .as_ref()
            .map(|c| (c.service(), c.facts()))
            .unwrap_or_default();
        ports.push(PortResult {
            host: t.host,
            ip: t.ip,
            port: t.port,
            proto: t.proto,
            responded: s.responded,
            service,
            facts,
            checks,
        });
    }
    let dead = ports.iter().filter(|p| !p.responded).count();
    if dead > 0 {
        notes.push(format!(
            "{dead} of {} ports did not answer, so nothing is known about them",
            ports.len()
        ));
    }
    notes.extend(not_scanned(&ports));
    findings.extend(crate::correlate::run(&ports));
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.certainty.cmp(&a.certainty))
            .then(a.host.cmp(&b.host))
            .then(a.port.cmp(&b.port))
            .then(a.check.cmp(&b.check))
    });
    Report {
        schema: 1,
        tool: "PortHound".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        started,
        finished: now(),
        complete,
        notes,
        findings,
        machines: crate::report::machines(&ports),
        ports,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ports_not_scanned() {
        use crate::model::*;
        let port = |ip: &str, port, l: &[u16]| PortResult {
            host: ip.into(),
            ip: ip.parse().unwrap(),
            port,
            proto: Proto::Tcp,
            responded: true,
            service: Service::default(),
            facts: [("msrpc.tcp_ports".to_string(), l.into())].into(),
            checks: vec![],
        };
        let l = [
            port("10.0.0.1", 135, &[49664, 52170]),
            port("10.0.0.1", 49664, &[]),
            port("10.0.0.2", 52170, &[]),
        ];
        assert_eq!(
            super::not_scanned(&l),
            ["10.0.0.1: RPC also uses tcp 52170, not in the list of ports to scan"]
        );
    }

    #[test]
    fn public_addresses() {
        for (a, w) in [
            ("8.8.8.8", true),
            ("10.1.1.1", false),
            ("100.64.0.1", false),
            ("172.20.0.1", false),
            ("127.0.0.1", false),
            ("2606:4700::1", true),
            ("fd00::1", false),
            ("::ffff:10.0.0.1", false),
            ("::1", false),
        ] {
            assert_eq!(super::is_public(a.parse().unwrap()), w, "{a}");
        }
    }
}
