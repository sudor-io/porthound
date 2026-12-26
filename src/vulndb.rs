//! Local vulnerability database: built from NVD, CISA KEV and EPSS, used offline.
//! Building it sends product names only. Nothing about scan targets leaves the machine.
use crate::model::*;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Range {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// The flaw exists only on this system, such as "windows".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cve {
    pub id: String,
    #[serde(default)]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub epss: Option<f64>,
    #[serde(default)]
    pub kev: bool,
    pub ranges: Vec<Range>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct VulnDb {
    pub schema: u32,
    pub built: u64,
    pub products: BTreeMap<String, Vec<Cve>>,
}

/// Products PortHound can recognise, as `vendor:product`.
pub const PRODUCTS: &[&str] = &[
    "openbsd:openssh",
    "dropbear_ssh_project:dropbear_ssh",
    "libssh:libssh",
    "vsftpd_project:vsftpd",
    "proftpd:proftpd",
    "pureftpd:pure-ftpd",
    "filezilla-project:filezilla_server",
    "exim:exim",
    "postfix:postfix",
    "sendmail:sendmail",
    "dovecot:dovecot",
    "f5:nginx",
    "apache:http_server",
    "microsoft:internet_information_services",
    "lighttpd:lighttpd",
    "elastic:elasticsearch",
    "mobyproject:moby",
    "apache:couchdb",
    "redis:redis",
    "lfprojects:valkey",
    "memcached:memcached",
    "mariadb:mariadb",
    "oracle:mysql",
    "postgresql:postgresql",
    "mongodb:mongodb",
    "isc:bind",
    "thekelleys:dnsmasq",
    "nlnetlabs:unbound",
    "microsoft:sql_server_2016",
    "microsoft:sql_server_2017",
    "microsoft:sql_server_2019",
    "microsoft:sql_server_2022",
    "microsoft:sql_server_2025",
    "samba:samba",
    "haproxy:haproxy",
    "squid-cache:squid",
    "openssl:openssl",
    "php:php",
    "apache:tomcat",
    "eclipse:jetty",
    "jenkins:jenkins",
    "grafana:grafana",
    "openresty:openresty",
    "vmware:rabbitmq",
    "eclipse:mosquitto",
    "minio:minio",
    "traefik:traefik",
    "caddyserver:caddy",
    "zabbix:zabbix",
    "elastic:kibana",
    "sonatype:nexus_repository_manager",
    "google:chrome",
    "mozilla:firefox",
    "mozilla:thunderbird",
    "7-zip:7-zip",
    "rarlab:winrar",
    "videolan:vlc_media_player",
    "putty:putty",
    "winscp:winscp",
    "notepad-plus-plus:notepad\\+\\+",
    "nodejs:node.js",
    "python:python",
    "oracle:jre",
    "adobe:acrobat_reader_dc",
    "wireshark:wireshark",
    "keepass:keepass",
    "teamviewer:teamviewer",
    "zoom:workplace_desktop",
    "git-scm:git",
    "libreoffice:libreoffice",
];

/// Names of installed programs and web components, and the product they belong to.
const PROGRAMS: &[(&str, &str)] = &[
    (r"^Google Chrome$", "google:chrome"),
    (r"^Mozilla Firefox\b", "mozilla:firefox"),
    (r"^Mozilla Thunderbird\b", "mozilla:thunderbird"),
    (r"^7-Zip\b", "7-zip:7-zip"),
    (r"^WinRAR\b", "rarlab:winrar"),
    (r"^VLC media player$", "videolan:vlc_media_player"),
    (r"^PuTTY\b", "putty:putty"),
    (r"^WinSCP\b", "winscp:winscp"),
    (r"^Notepad\+\+", "notepad-plus-plus:notepad\\+\\+"),
    (r"^Node\.js$", "nodejs:node.js"),
    (r"^Python \d[\d.]* \(", "python:python"),
    (r"^Adobe Acrobat", "adobe:acrobat_reader_dc"),
    (r"^Wireshark\b", "wireshark:wireshark"),
    (r"^KeePass Password Safe", "keepass:keepass"),
    (r"^TeamViewer", "teamviewer:teamviewer"),
    (r"^Zoom( Workplace)?\b", "zoom:workplace_desktop"),
    (r"^Git$", "git-scm:git"),
    (r"^LibreOffice", "libreoffice:libreoffice"),
    (r"^OpenSSL\b", "openssl:openssl"),
    (r"^PHP$", "php:php"),
    (r"^Apache Tomcat\b", "apache:tomcat"),
    (r"^Jenkins$", "jenkins:jenkins"),
    (r"^Grafana$", "grafana:grafana"),
    (r"^Kibana$", "elastic:kibana"),
    (r"^MinIO$", "minio:minio"),
    (r"^Zabbix$", "zabbix:zabbix"),
    (r"^Nexus Repository$", "sonatype:nexus_repository_manager"),
    (r"^FileZilla Server", "filezilla-project:filezilla_server"),
    (r"^MySQL Server\b", "oracle:mysql"),
    (r"^MariaDB\b", "mariadb:mariadb"),
    (r"^PostgreSQL\b", "postgresql:postgresql"),
];

pub fn default_path() -> PathBuf {
    data_dir().join("vulndb.json")
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| ".".into());
    base.join("porthound")
}

#[derive(PartialEq, Debug)]
enum Part {
    N(u64),
    S(String),
}

fn parts(v: &str) -> Vec<Part> {
    let mut out: Vec<Part> = vec![];
    for c in v.trim_start_matches('v').chars() {
        match (c.to_digit(10), out.last_mut()) {
            (Some(d), Some(Part::N(n))) => *n = n.saturating_mul(10).saturating_add(d as u64),
            (Some(d), _) => out.push(Part::N(d as u64)),
            (None, Some(Part::S(s))) => s.push(c.to_ascii_lowercase()),
            (None, _) => out.push(Part::S(c.to_ascii_lowercase().to_string())),
        }
    }
    // Separators only separate.
    out.retain_mut(|p| match p {
        Part::S(s) => {
            s.retain(|c| c.is_ascii_alphanumeric());
            !s.is_empty()
        }
        _ => true,
    });
    out
}

/// Compares versions such as 9.6p1, 10.11.6 and 7.0-rc1.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parts(a), parts(b));
    let pre = |s: &str| {
        ["rc", "alpha", "beta", "dev", "pre", "m"]
            .iter()
            .any(|p| s.starts_with(p))
    };
    for i in 0..a.len().max(b.len()) {
        let o = match (a.get(i), b.get(i)) {
            (Some(Part::N(x)), Some(Part::N(y))) => x.cmp(y),
            (Some(Part::S(x)), Some(Part::S(y))) => pre(y).cmp(&pre(x)).then(x.cmp(y)),
            (Some(Part::N(x)), None) => x.cmp(&0),
            (None, Some(Part::N(y))) => 0.cmp(y),
            // 9.6p1 is after 9.6; 7.0-rc1 is before 7.0. A further number beats both.
            (Some(Part::S(x)), None) => {
                if pre(x) {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (None, Some(Part::S(y))) => {
                if pre(y) {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (Some(Part::S(_)), Some(Part::N(_))) => Ordering::Less,
            (Some(Part::N(_)), Some(Part::S(_))) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

impl Range {
    pub fn has(&self, v: &str) -> bool {
        if let Some(e) = &self.exact {
            return compare(v, e).is_eq();
        }
        self.from.as_ref().is_none_or(|x| compare(v, x).is_ge())
            && self.after.as_ref().is_none_or(|x| compare(v, x).is_gt())
            && self.to.as_ref().is_none_or(|x| compare(v, x).is_le())
            && self.before.as_ref().is_none_or(|x| compare(v, x).is_lt())
    }
}

impl VulnDb {
    pub fn load(p: &Path) -> Result<Option<VulnDb>> {
        match std::fs::read(p) {
            Ok(b) => {
                let d: VulnDb = serde_json::from_slice(&b).with_context(|| {
                    format!("{} is damaged; run 'porthound db update'", p.display())
                })?;
                if d.schema != 1 {
                    bail!(
                        "the vulnerability database has another format; run 'porthound db update'"
                    );
                }
                Ok(Some(d))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| p.display().to_string()),
        }
    }

    /// `os` is what we know about the system. A flaw limited to one system needs a match there.
    pub fn matching(&self, cpe: &str, v: &str, os: Option<&str>) -> Option<Vec<&Cve>> {
        let os = os.unwrap_or("").to_lowercase();
        let here = |r: &Range| r.on.as_ref().is_none_or(|o| os.contains(o.as_str()));
        let mut l: Vec<&Cve> = self
            .products
            .get(cpe)?
            .iter()
            .filter(|c| c.ranges.iter().any(|r| here(r) && r.has(v)))
            .collect();
        let score = |c: &Cve| (c.kev, c.epss.unwrap_or(0.0), c.cvss.unwrap_or(0.0));
        l.sort_by(|a, b| score(b).partial_cmp(&score(a)).unwrap_or(Ordering::Equal));
        Some(l)
    }

    /// Installed programs and web components with known flaws.
    pub fn programs(
        &self,
        t: &Target,
        s: &Service,
        apps: &[(String, String)],
        installed: bool,
    ) -> Vec<Finding> {
        static P: std::sync::OnceLock<Vec<(regex::Regex, &str)>> = std::sync::OnceLock::new();
        let p = P.get_or_init(|| {
            PROGRAMS
                .iter()
                .map(|(r, c)| (regex::Regex::new(r).expect("program pattern"), *c))
                .collect()
        });
        let mut seen = std::collections::BTreeSet::new();
        apps.iter().filter_map(|(name, v)| {
            let cpe = p.iter().find(|(r, _)| r.is_match(name))?.1;
            if !v.starts_with(|c: char| c.is_ascii_digit()) || !seen.insert((cpe, v.clone())) {
                return None;
            }
            // Only Windows machines give a list of installed programs.
            let os = if installed { Some("windows".into()) } else { s.os.clone() };
            let s = Service { product: Some(name.clone()), cpe: Some(cpe.into()), os, ..s.clone() };
            let mut f = self.check(t, &s, cpe, v)??;
            f.id = finding_id(&["vulnerable-program", cpe, &t.host, &t.ip.to_string(), &t.port.to_string()]);
            f.check = "vulnerable-program".into();
            if installed {
                f.certainty = Certainty::Likely;
                f.description = "PortHound read the installed version after logging in and compared it with public CVE records.".into();
                f.fix = format!("Update {name} to the newest version, or remove it if nobody uses it.");
            }
            Some(f)
        }).collect()
    }

    /// None: product unknown to the database. Some(None): known, nothing matches.
    pub fn check(&self, t: &Target, s: &Service, cpe: &str, v: &str) -> Option<Option<Finding>> {
        let l = self.matching(cpe, v, s.os.as_deref())?;
        if l.is_empty() {
            return Some(None);
        }
        let kev = l.iter().filter(|c| c.kev).count();
        let top = l.iter().filter_map(|c| c.cvss).fold(0.0, f64::max);
        let severity = match top {
            x if x >= 9.0 && kev > 0 => Severity::Critical,
            x if x >= 7.0 => Severity::High, // unconfirmed, so not critical on its own
            x if x >= 4.0 => Severity::Medium,
            _ => Severity::Low,
        };
        let name = s.product.clone().unwrap_or_else(|| s.name.clone());
        Some(Some(Finding {
            id: finding_id(&["cve-match", &t.host, &t.ip.to_string(), &t.port.to_string(), &t.proto.to_string()]),
            check: "cve-match".into(),
            title: format!("{name} {v} may be affected by {} known {}", l.len(), if l.len() == 1 { "vulnerability" } else { "vulnerabilities" }),
            severity,
            certainty: Certainty::Possible,
            host: t.host.clone(),
            ip: Some(t.ip),
            port: Some(t.port),
            proto: Some(t.proto),
            service: s.name.clone(),
            description: "This is based only on the version the service announced. Linux distributions often fix flaws without changing that version, so confirm the installed package before acting.".into(),
            fix: format!("Update {name} to the newest supported version, or confirm that the installed package already has the fixes."),
            evidence: [("product".to_string(), json!(name)), ("version".into(), json!(v)), ("known_exploited".into(), json!(kev))].into(),
            references: l.iter().take(5).map(|c| format!("https://nvd.nist.gov/vuln/detail/{}", c.id)).collect(),
            cves: l.iter().map(|c| CveHit { id: c.id.clone(), cvss: c.cvss, epss: c.epss, known_exploited: c.kev }).collect(),
        }))
    }
}

/// Tries IPv4 first, and IPv6 only when IPv4 cannot connect. Many networks have IPv6
/// addresses that lead nowhere, and waiting for each one used up the time for the download.
fn get(url: &str, limit: Duration) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    use ureq::{Error, Timeout, config::IpFamily};
    let ask = |family| {
        let mut q = ureq::get(url)
            .config()
            .https_only(true)
            .ip_family(family)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_global(Some(limit))
            .build()
            .header(
                "User-Agent",
                concat!("PortHound/", env!("CARGO_PKG_VERSION")),
            )
            .header("Accept", "application/json, */*");
        // An NVD key makes updates faster. It goes to NVD only.
        if let Some(k) = std::env::var("NVD_API_KEY")
            .ok()
            .filter(|_| url.starts_with(NVD))
        {
            q = q.header("apiKey", k);
        }
        q.call()
    };
    match ask(IpFamily::Ipv4Only) {
        Err(
            e @ (Error::Io(_)
            | Error::HostNotFound
            | Error::ConnectionFailed
            | Error::Timeout(Timeout::Connect | Timeout::Resolve)),
        ) => ask(IpFamily::Ipv6Only).map_err(|_| e),
        x => x,
    }
}

const NVD: &str = "https://services.nvd.nist.gov/";

/// Spaces out requests to NVD, which allows five in thirty seconds without a key.
fn nvd_turn() {
    static NEXT: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let gap = Duration::from_millis(if std::env::var_os("NVD_API_KEY").is_some() {
        700
    } else {
        6200
    });
    let mut next = NEXT.lock().unwrap();
    let now = std::time::Instant::now();
    let turn = next.map_or(now, |n| n.max(now));
    *next = Some(turn + gap);
    drop(next);
    std::thread::sleep(turn - now);
}

/// Like `download`, for files too large to hold in memory.
pub fn download_to(url: &str, to: &Path) -> Result<()> {
    let mut last = None;
    for wait in [0, 8, 30] {
        std::thread::sleep(Duration::from_secs(wait));
        let r = get(url, Duration::from_secs(3600));
        match r.map_err(anyhow::Error::from).and_then(|mut r| {
            Ok(std::io::copy(
                &mut r.body_mut().with_config().limit(8 << 30).reader(),
                &mut std::fs::File::create(to)?,
            )?)
        }) {
            Ok(_) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap()).with_context(|| format!("download failed: {url}"))
}

/// Downloads public data over HTTPS. Retries twice, because these services limit requests.
pub fn download(url: &str) -> Result<Vec<u8>> {
    let mut last = None;
    for wait in [0, 8, 30] {
        std::thread::sleep(Duration::from_secs(wait));
        if url.starts_with(NVD) {
            nvd_turn();
        }
        match get(url, Duration::from_secs(300))
            .map_err(anyhow::Error::from)
            .and_then(|mut r| Ok(r.body_mut().with_config().limit(1 << 30).read_to_vec()?))
        {
            Ok(v) => return Ok(v),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap())
        .with_context(|| format!("download failed: {}", url.split('?').next().unwrap_or(url)))
}

pub fn fetch(url: &str) -> Result<Value> {
    serde_json::from_slice(&download(url)?)
        .with_context(|| format!("unexpected reply: {}", url.split('?').next().unwrap_or(url)))
}

/// Writes beside the old file, then swaps, so a failure never leaves half a file.
pub fn save(path: &Path, b: &[u8]) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, b)?;
    Ok(std::fs::rename(&tmp, path)?)
}

/// Splits a CPE name. A colon can be part of a value when a backslash comes before it.
fn cpe_fields(c: &str) -> Vec<String> {
    let (mut out, mut esc) = (vec![String::new()], false);
    for x in c.chars() {
        if x == ':' && !esc {
            out.push(String::new());
        } else {
            out.last_mut().unwrap().push(x);
        }
        esc = x == '\\' && !esc;
    }
    out
}

/// SQL Server tells the network 15.0.2000, but NVD writes 15.0.2000.5. The third number
/// alone identifies an update, so drop the fourth. Otherwise the first build would seem
/// older than the flaw, and a fixed build older than its own fix.
fn whole_builds(r: &mut Range) {
    for v in [
        &mut r.exact,
        &mut r.from,
        &mut r.after,
        &mut r.to,
        &mut r.before,
    ]
    .into_iter()
    .flatten()
    {
        *v = v.split('.').take(3).collect::<Vec<_>>().join(".");
    }
}

pub fn from_nvd(v: &Value, cpe: &str) -> Option<Cve> {
    let c = &v["cve"];
    if c["vulnStatus"] == "Rejected" {
        return None;
    }
    let mut ranges = vec![];
    for conf in c["configurations"].as_array()? {
        // "AND" means the flaw needs a certain system too. Keep it when that system has a name
        // we can recognise, and drop it otherwise.
        let mut on = None;
        if conf["operator"] == "AND" {
            on = conf["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten())
                .find_map(|m| {
                    let c = m["criteria"]
                        .as_str()
                        .filter(|_| m["vulnerable"] == false)?;
                    [
                        "windows", "debian", "ubuntu", "red_hat", "fedora", "freebsd",
                    ]
                    .iter()
                    .find(|o| {
                        c.starts_with("cpe:2.3:o:")
                            && c.split(':').nth(4).is_some_and(|p| p.starts_with(**o))
                    })
                    .map(|o| o.to_string())
                });
            if on.is_none() {
                continue;
            }
        }
        for m in conf["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|n| n["negate"] != true && n["operator"] != "AND")
            .flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten())
        {
            let f: Vec<String> = cpe_fields(m["criteria"].as_str()?);
            let f: Vec<&str> = f.iter().map(|x| x.as_str()).collect();
            if m["vulnerable"] != true || f.len() < 8 || format!("{}:{}", f[3], f[4]) != cpe {
                continue;
            }
            // The entry can be for one system only. Installed programs are read from Windows, so
            // that one is kept with its condition. Others are things we did not detect.
            let on = match f.get(10) {
                None | Some(&"*") | Some(&"-") => on.clone(),
                Some(&"windows") => Some("windows".into()),
                _ => continue,
            };
            let g = |k: &str| m[k].as_str().map(String::from);
            let r = Range {
                exact: None,
                from: g("versionStartIncluding"),
                after: g("versionStartExcluding"),
                to: g("versionEndIncluding"),
                before: g("versionEndExcluding"),
                on: on.clone(),
            };
            match f[5] {
                "-" => {}
                "*" if Range {
                    on: None,
                    ..r.clone()
                } == Range::default() => {} // "all versions" says nothing useful
                "*" => ranges.push(r),
                x => ranges.push(Range {
                    exact: Some(if matches!(f[6], "*" | "-") {
                        x.into()
                    } else {
                        format!("{x}{}", f[6])
                    }),
                    on: on.clone(),
                    ..Default::default()
                }),
            }
        }
    }
    if ranges.is_empty() {
        return None;
    }
    if cpe.starts_with("microsoft:sql_server_") {
        ranges.iter_mut().for_each(whole_builds);
    }
    let cvss = [
        "cvssMetricV31",
        "cvssMetricV40",
        "cvssMetricV30",
        "cvssMetricV2",
    ]
    .iter()
    .find_map(|k| {
        let a = c["metrics"][k].as_array()?;
        a.iter().find(|m| m["type"] == "Primary").or(a.first())?["cvssData"]["baseScore"].as_f64()
    });
    Some(Cve {
        id: c["id"].as_str()?.into(),
        cvss,
        epss: None,
        kev: false,
        ranges,
    })
}

fn product(p: &str) -> Result<Vec<Cve>> {
    let (mut l, mut start) = (vec![], 0);
    loop {
        let v = fetch(&format!(
            "{NVD}rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:{}&startIndex={start}",
            p.replace('+', "%2B").replace('\\', "%5C")
        ))?;
        let a = v["vulnerabilities"]
            .as_array()
            .context("unexpected NVD reply")?;
        l.extend(a.iter().filter_map(|x| from_nvd(x, p)));
        start += a.len();
        if a.is_empty() || start as u64 >= v["totalResults"].as_u64().unwrap_or(0) {
            return Ok(l);
        }
    }
}

pub fn update(path: &Path) -> Result<()> {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };
    let mut d = VulnDb {
        schema: 1,
        built: now(),
        ..Default::default()
    };
    // NVD can take a minute for one answer, so ask for several products at the same time.
    let (next, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let got = Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..12 {
            s.spawn(|| {
                while let Some(p) = PRODUCTS.get(next.fetch_add(1, Relaxed)) {
                    let r = product(p);
                    let n = done.fetch_add(1, Relaxed) + 1;
                    match &r {
                        Ok(l) => eprintln!("[{n}/{}] {p}: {} CVEs", PRODUCTS.len(), l.len()),
                        Err(e) => eprintln!("[{n}/{}] {p}: {e:#}", PRODUCTS.len()),
                    }
                    got.lock().unwrap().push((*p, r));
                }
            });
        }
    });
    let mut old = VulnDb::load(path).ok().flatten().unwrap_or_default();
    let mut failed = vec![];
    for (p, r) in got.into_inner().unwrap() {
        match r {
            Ok(l) => {
                d.products.insert(p.to_string(), l);
            }
            // Older data is better than none. Without any, reports say "not known".
            Err(_) => {
                failed.push(p);
                if let Some(l) = old.products.remove(p) {
                    d.products.insert(p.to_string(), l);
                }
            }
        }
    }
    if failed.len() == PRODUCTS.len() {
        bail!("NVD did not answer; nothing was changed");
    }
    let k = fetch(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    )?;
    let kev: std::collections::HashSet<&str> = k["vulnerabilities"]
        .as_array()
        .context("unexpected KEV reply")?
        .iter()
        .filter_map(|v| v["cveID"].as_str())
        .collect();
    let ids: Vec<String> = d
        .products
        .values()
        .flatten()
        .map(|c| c.id.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut epss = BTreeMap::new();
    for g in ids.chunks(100) {
        let v = fetch(&format!(
            "https://api.first.org/data/v1/epss?cve={}",
            g.join(",")
        ))?;
        for e in v["data"].as_array().into_iter().flatten() {
            if let (Some(i), Some(s)) = (
                e["cve"].as_str(),
                e["epss"].as_str().and_then(|s| s.parse::<f64>().ok()),
            ) {
                epss.insert(i.to_string(), s);
            }
        }
    }
    for c in d.products.values_mut().flatten() {
        c.kev = kev.contains(c.id.as_str());
        c.epss = epss.get(&c.id).copied();
    }
    save(path, &serde_json::to_vec(&d)?)?;
    eprintln!("Saved {} CVEs to {}", ids.len(), path.display());
    if !failed.is_empty() {
        eprintln!(
            "Not updated, so older data or none is used: {}. Run this again later.",
            failed.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        for (a, b, o) in [
            ("9.6p1", "9.6", Ordering::Greater),
            ("9.6p1", "9.8", Ordering::Less),
            ("9.6p1", "9.6p2", Ordering::Less),
            ("10.0p2", "9.9", Ordering::Greater),
            ("7.0-rc1", "7.0", Ordering::Less),
            ("7.0", "7.0.0", Ordering::Equal),
            ("1.10", "1.9", Ordering::Greater),
            ("4.98", "4.98.1", Ordering::Less),
            ("2.4.49", "2.4.49", Ordering::Equal),
            ("9.6p1", "9.6.1", Ordering::Less),
            ("1.3.8b", "1.3.8", Ordering::Greater),
        ] {
            assert_eq!(compare(a, b), o, "{a} {b}");
            assert_eq!(compare(b, a), o.reverse(), "{b} {a}");
        }
    }
    #[test]
    fn sql_server_builds() {
        let m = |from: &str, end: &str| json!({"vulnerable": true, "criteria": "cpe:2.3:a:microsoft:sql_server_2019:*:*:*:*:*:*:x64:*", "versionStartIncluding": from, "versionEndExcluding": end});
        let v = json!({"cve": {"id": "CVE-1-3", "metrics": {}, "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            m("15.0.2000.5", "15.0.2116.2"), m("15.0.4003.23", "15.0.4382.1")]}]}]}});
        let cpe = "microsoft:sql_server_2019";
        let mut d = VulnDb::default();
        d.products
            .insert(cpe.into(), vec![from_nvd(&v, cpe).unwrap()]);
        for (build, hit) in [
            ("15.0.2000", true),
            ("15.0.2115", true),
            ("15.0.2116", false),
            ("15.0.4003", true),
            ("15.0.4382", false),
        ] {
            assert_eq!(
                !d.matching(cpe, build, None).unwrap().is_empty(),
                hit,
                "{build}"
            );
        }
        // A database from before these products must not look like a clean result.
        assert!(VulnDb::default().matching(cpe, "15.0.2000", None).is_none());
    }
    #[test]
    fn platforms() {
        let v = json!({"cve": {"id": "CVE-1-2", "metrics": {}, "configurations": [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "versionEndExcluding": "8.1.29"}]},
            {"operator": "OR", "cpeMatch": [{"vulnerable": false, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}});
        let mut d = VulnDb::default();
        d.products
            .insert("php:php".into(), vec![from_nvd(&v, "php:php").unwrap()]);
        let n = |os| d.matching("php:php", "8.1.0", os).unwrap().len();
        assert_eq!(
            (n(Some("Windows Server 2022")), n(Some("Debian")), n(None)),
            (1, 0, 0)
        );
    }
    #[test]
    fn nvd() {
        let m = |crit: &str, end: &str| json!({"vulnerable": true, "criteria": crit, "versionEndExcluding": end});
        let v = |op: &str, m: Value| json!({"cve": {"id": "CVE-1-1", "metrics": {}, "configurations": [{"operator": op, "nodes": [{"operator": "OR", "cpeMatch": [m]}]}]}});
        let c = from_nvd(
            &v("OR", m("cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*", "6.2.7")),
            "redis:redis",
        )
        .unwrap();
        assert!(c.ranges[0].has("6.0.1") && !c.ranges[0].has("6.2.7"));
        assert!(
            from_nvd(
                &v("AND", m("cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*", "6.2.7")),
                "redis:redis"
            )
            .is_none()
        );
        assert!(
            from_nvd(
                &v("OR", m("cpe:2.3:a:other:redis:*:*:*:*:*:*:*:*", "6.2.7")),
                "redis:redis"
            )
            .is_none()
        );
        let z = |os: &str| json!({"cve": {"id": "CVE-9", "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [m(&format!("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:{os}:*:*"), "6.0.0")]}]}]}});
        assert_eq!(
            from_nvd(&z("windows"), "zoom:workplace_desktop")
                .unwrap()
                .ranges[0]
                .on
                .as_deref(),
            Some("windows")
        );
        assert!(
            from_nvd(&z("macos"), "zoom:workplace_desktop").is_none_or(|c| c.ranges.is_empty())
        );
        let e = from_nvd(&v("OR", json!({"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"})), "openbsd:openssh").unwrap();
        assert!(e.ranges[0].has("9.6p1") && !e.ranges[0].has("9.6"));
    }
}
