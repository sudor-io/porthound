//! Works out what is really running on a port, from its replies.
use crate::{
    model::{Identified, Proto, Service, Target, clean_bytes},
    net::{Conn, Net},
    proto::{databases as db, dcerpc, files, http, infra, ldap, rdp, smb, text},
};
use anyhow::{Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::{sync::OnceLock, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Print {
    service: String,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    cpe: Option<String>,
    #[serde(rename = "match")]
    pattern: String,
}

fn prints() -> &'static [(Print, Regex)] {
    static P: OnceLock<Vec<(Print, Regex)>> = OnceLock::new();
    P.get_or_init(|| {
        let v: Vec<Print> = serde_yaml_ng::from_str(include_str!("../data/fingerprints.yaml"))
            .expect("fingerprints.yaml");
        v.into_iter()
            .map(|p| {
                let r = Regex::new(&p.pattern).expect("fingerprint pattern");
                (p, r)
            })
            .collect()
    })
}

/// Match a banner. `web` selects HTTP Server headers instead of greetings.
fn fingerprint(b: &str, web: bool) -> Option<Service> {
    prints()
        .iter()
        .filter(|(p, _)| (p.service == "http-server") == web)
        .find_map(|(p, r)| {
            let c = r.captures(b)?;
            let g = |n: &str| c.name(n).map(|m| m.as_str().to_string());
            Some(Service {
                name: p.service.clone(),
                product: p.product.clone(),
                version: g("v"),
                os: g("os"),
                cpe: p.cpe.clone(),
                banner: Some(b.to_string()),
                ..Default::default()
            })
        })
}

fn greeting(b: &[u8]) -> Option<Service> {
    if let Some(s) = db::mysql_greeting(b) {
        return Some(s);
    }
    if b.first() == Some(&255) && b.len() >= 3 && matches!(b[1], 250..=254) {
        return Some(Service {
            name: "telnet".into(),
            banner: Some(text::telnet_text(b)).filter(|t| !t.is_empty()),
            ..Default::default()
        });
    }
    fingerprint(&clean_bytes(b, 300), false)
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Probe {
    Http,
    Redis,
    Smb,
    Rdp,
    Ldap,
    Postgres,
    Mssql,
    Mongo,
    Mqtt,
    Dns,
    Memcached,
    Rpc,
    X11,
    Oracle,
    Msrpc,
    Kerberos,
    Adws,
}
use Probe::*;

const ALL: &[Probe] = &[
    Http, Redis, Ldap, Postgres, Mongo, Mqtt, Memcached, Rdp, Smb, Mssql, Msrpc, Rpc, Dns, Oracle,
    X11, Kerberos,
];

fn hints(port: u16) -> &'static [Probe] {
    match port {
        80
        | 443
        | 2375
        | 2376
        | 3000
        | 5000
        | 5984
        | 5985
        | 5986
        | 8000..=8882
        | 8884..=8999
        | 9000
        | 9200
        | 9443 => &[Http],
        53 => &[Dns],
        88 => &[Kerberos],
        111 | 2049 | 20048 => &[Rpc],
        135 | 593 => &[Msrpc],
        139 | 445 => &[Smb],
        389 | 636 | 3268 | 3269 => &[Ldap],
        1433 => &[Mssql],
        1521..=1529 => &[Oracle],
        1883 | 8883 => &[Mqtt],
        3389 | 3390 => &[Rdp],
        5432 | 5433 => &[Postgres],
        6000..=6010 => &[X11],
        6379 | 6380 => &[Redis],
        9389 => &[Adws],
        11211 => &[Memcached],
        27017..=27019 => &[Mongo],
        _ => &[],
    }
}

/// The usual service for a port. Used only when nothing answered, and marked as a guess.
fn usual(port: u16, proto: Proto) -> &'static str {
    match (port, proto) {
        (21, _) => "ftp",
        (22, _) => "ssh",
        (23, _) => "telnet",
        (25 | 465 | 587, _) => "smtp",
        (53, _) => "dns",
        (80 | 8080 | 443 | 8443, _) => "http",
        (88, _) => "kerberos",
        (110 | 995, _) => "pop3",
        (111, _) => "rpcbind",
        (123, Proto::Udp) => "ntp",
        (135, _) => "msrpc",
        (137, Proto::Udp) => "netbios",
        (139 | 445, _) => "smb",
        (143 | 993, _) => "imap",
        (161, Proto::Udp) => "snmp",
        (389 | 636 | 3268 | 3269, _) => "ldap",
        (464, _) => "kpasswd",
        (593, _) => "msrpc-http",
        (623, Proto::Udp) => "ipmi",
        (873, _) => "rsync",
        (1433, _) => "mssql",
        (1521, _) => "oracle",
        (1883 | 8883, _) => "mqtt",
        (2049, _) => "nfs",
        (2375 | 2376, _) => "docker",
        (3306, _) => "mysql",
        (3389, _) => "rdp",
        (5432, _) => "postgresql",
        (5900..=5910, _) => "vnc",
        (5985 | 5986, _) => "winrm",
        (6000..=6010, _) => "x11",
        (6379, _) => "redis",
        (9200, _) => "elasticsearch",
        (11211, _) => "memcached",
        (27017, _) => "mongodb",
        _ => "unknown",
    }
}

async fn open(net: &Net, t: &Target, tls: bool) -> Result<Conn> {
    let c = net.tcp(t.ip, t.port).await?;
    if tls { c.tls(&t.host).await } else { Ok(c) }
}

async fn run_probe(net: &Net, t: &Target, p: Probe, tls: bool) -> Result<Service> {
    if tls
        && matches!(
            p,
            Smb | Rdp | Postgres | Mssql | Msrpc | Rpc | Oracle | X11 | Kerberos | Dns | Adws
        )
    {
        bail!("not used inside TLS");
    }
    if p == Smb {
        return smb::probe(net, t.ip, t.port).await;
    }
    let mut c = open(net, t, tls).await?;
    match p {
        Http => {
            let s = http::probe(c, &t.host, t.port).await?;
            // Refine a plain web server from its Server header.
            if s.name == "http" {
                if let Some(f) = s.banner.as_deref().and_then(|b| fingerprint(b, true)) {
                    return Ok(Service {
                        name: "http".into(),
                        ..f
                    });
                }
            }
            Ok(s)
        }
        Redis => db::redis_probe(c).await,
        Ldap => ldap::probe(c).await,
        Rdp => rdp::probe(c).await,
        Postgres => db::postgres_probe(c).await,
        Mssql => db::mssql_probe(c).await,
        Mongo => db::mongodb_probe(c).await,
        Mqtt => infra::mqtt_probe(c).await,
        Memcached => db::memcached_probe(c).await,
        Rpc => files::probe(c).await,
        X11 => infra::x11_probe(c).await,
        Oracle => db::oracle_probe(c).await,
        Msrpc => dcerpc::probe(c).await,
        Dns => {
            let r = infra::dns_tcp(&mut c, &infra::version_query()).await?;
            if !infra::is_dns(&r) {
                bail!("not DNS")
            }
            Ok(infra::dns_service(&r))
        }
        Adws => infra::adws_probe(c).await,
        Kerberos => {
            let r = infra::krb_tcp(&mut c).await?;
            if infra::krb_error(&r).is_none() {
                bail!("not Kerberos")
            }
            Ok(Service {
                name: "kerberos".into(),
                ..Default::default()
            })
        }
        Smb => unreachable!(),
    }
}

/// Greeting first, then the likely probes, then everything else a few at a time.
async fn layer(net: &Net, t: &Target, tls: bool, first: Option<Conn>) -> Option<Service> {
    let hint = hints(t.port);
    let mut unknown = None;
    let mut first = first;
    // Windows gives these ports to RPC, which stays silent when asked anything else. Trying
    // it first saves many seconds on each one.
    let rpc = !tls && (t.port >= 49152 || t.port == 5040);
    if rpc {
        first = None;
        if let Ok(s) = run_probe(net, t, Msrpc, tls).await {
            return Some(s);
        }
    }
    if hint.is_empty() || tls {
        // Reuse the connection that proved the port is open: some servers block
        // clients that open several and drop them.
        let c = match first {
            Some(c) => Ok(c),
            None => open(net, t, tls).await,
        };
        if let Ok(mut c) = c {
            let wait = if matches!(t.port, 21..=25 | 110 | 143 | 465 | 587 | 993 | 995 | 3306 | 5900..=5910)
            {
                net.timeout()
            } else {
                Duration::from_millis(1500).min(net.timeout())
            };
            let b = c.drain(wait, Duration::from_millis(100), 2048).await;
            if !b.is_empty() {
                if let Some(s) = greeting(&b) {
                    return Some(s);
                }
                unknown = Some(clean_bytes(&b, 200));
            }
        }
    } else {
        drop(first);
    }
    // `first` is gone by now. Holding one connection while waiting for another can lock up.
    let mut slow = vec![];
    for p in hint {
        match run_probe(net, t, *p, tls).await {
            Ok(s) => return Some(s),
            Err(e) if e.to_string().contains("timed out") => slow.push(*p),
            Err(_) => {}
        }
    }
    let rest: Vec<_> = ALL
        .iter()
        .filter(|p| !hint.contains(p) && !(rpc && **p == Msrpc))
        .collect();
    for group in rest.chunks(4) {
        let r = futures::future::join_all(group.iter().map(|p| run_probe(net, t, **p, tls))).await;
        if let Some(s) = r.into_iter().flatten().next() {
            return Some(s);
        }
    }
    // Some servers, such as IIS, need many seconds to wake up for their first request.
    for p in slow {
        if let Ok(s) = run_probe(net, t, p, tls).await {
            return Some(s);
        }
    }
    // A service on an unexpected port may still have a greeting we skipped.
    if !hint.is_empty() && !tls {
        if let Ok(mut c) = open(net, t, false).await {
            let b = c
                .drain(
                    Duration::from_millis(1500),
                    Duration::from_millis(100),
                    2048,
                )
                .await;
            if let Some(s) = greeting(&b) {
                return Some(s);
            }
        }
    }
    unknown.map(|b| Service {
        name: "unknown".into(),
        banner: Some(b),
        ..Default::default()
    })
}

/// UDP ports stay silent unless asked in their own protocol.
pub fn has_udp_probe(port: u16) -> bool {
    matches!(port, 53 | 88 | 123 | 137 | 161 | 623 | 1434 | 11211)
}

async fn udp(net: &Net, t: &Target) -> Option<Service> {
    let named = |n: &str| {
        Some(Service {
            name: n.into(),
            ..Default::default()
        })
    };
    let ask = |q: Vec<u8>| async move { net.udp(t.ip, t.port, &q).await.ok() };
    match t.port {
        53 => ask(infra::version_query())
            .await
            .filter(|b| infra::is_dns(b))
            .map(|b| infra::dns_service(&b)),
        88 => ask(infra::krb_request())
            .await
            .and_then(|b| infra::krb_error(&b))
            .and_then(|_| named("kerberos")),
        123 => ask(infra::ntp_query())
            .await
            .filter(|b| b.len() >= 48 && b[0] & 7 == 4)
            .and_then(|_| named("ntp")),
        137 => ask(infra::nbstat_query())
            .await
            .and_then(|b| infra::nbstat(&b))
            .and_then(|_| named("netbios")),
        161 => ask(infra::snmp_discovery())
            .await
            .filter(|b| b.first() == Some(&0x30))
            .and_then(|_| named("snmp")),
        623 => ask(infra::ipmi_caps())
            .await
            .and_then(|b| infra::ipmi_parse(&b))
            .and_then(|_| named("ipmi")),
        1434 => ask(vec![2])
            .await
            .and_then(|b| db::mssql_browser(&b))
            .map(|v| Service {
                name: "mssql-browser".into(),
                banner: Some(v.join("; ")),
                ..Default::default()
            }),
        11211 => ask(db::memcached_udp_query())
            .await
            .filter(|b| b.windows(8).any(|w| w == b"VERSION "))
            .and_then(|_| named("memcached-udp")),
        _ => None,
    }
}

/// Returns (did the port answer at all, service).
pub async fn run(net: &Net, t: &Target) -> (bool, Service) {
    let guess = Service {
        name: usual(t.port, t.proto).into(),
        ..Default::default()
    };
    let sure = |s: Service, tls| Service {
        tls,
        identified: if s.name == "unknown" {
            Identified::Guess
        } else {
            Identified::Confirmed
        },
        ..s
    };
    if t.proto == Proto::Udp {
        return match udp(net, t).await {
            Some(s) => (true, sure(s, false)),
            None => (false, guess),
        };
    }
    let Ok(c) = net.tcp(t.ip, t.port).await else {
        return (false, guess);
    };
    let mut first = Some(c);
    // Some ports are nearly always TLS; for the rest, try plain text first.
    let tls_first = matches!(
        t.port,
        443 | 465 | 636 | 993 | 995 | 2376 | 3269 | 5986 | 6380 | 8443 | 8883 | 9443
    );
    let mut best = None;
    if tls_first {
        first = None;
    }
    for tls in [tls_first, !tls_first] {
        if tls && open(net, t, true).await.is_err() {
            continue;
        }
        let c = if tls { None } else { first.take() };
        match layer(net, t, tls, c).await {
            // Web servers answer plain HTTP on a TLS port with an error page.
            Some(s)
                if !tls && s.name == "http" && !tls_first && open(net, t, true).await.is_ok() =>
            {
                let inner = layer(net, t, true, None).await.unwrap_or(s);
                return (true, sure(inner, true));
            }
            Some(s) if s.name != "unknown" => return (true, sure(s, tls)),
            Some(s) => best = Some(sure(s, tls)),
            None if tls => {
                best = Some(Service {
                    name: "tls".into(),
                    tls: true,
                    identified: Identified::Confirmed,
                    ..Default::default()
                })
            }
            None => {}
        }
    }
    (true, best.unwrap_or(guess))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn banners() {
        let g = |b: &[u8]| {
            greeting(b).map(|s| {
                (
                    s.name,
                    s.product.unwrap_or_default(),
                    s.version.unwrap_or_default(),
                )
            })
        };
        let w = |a: &str, b: &str, c: &str| Some((a.to_string(), b.to_string(), c.to_string()));
        assert_eq!(
            g(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"),
            w("ssh", "OpenSSH", "9.6p1")
        );
        assert_eq!(
            g(b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n"),
            w("ssh", "OpenSSH for Windows", "9.5")
        );
        assert_eq!(g(b"SSH-2.0-Cisco-1.25\r\n"), w("ssh", "", ""));
        assert_eq!(g(b"220 (vsFTPd 3.0.5)\r\n"), w("ftp", "vsftpd", "3.0.5"));
        assert_eq!(
            g(b"220 mx ESMTP Exim 4.98 Tue\r\n"),
            w("smtp", "Exim", "4.98")
        );
        assert_eq!(g(b"\xff\xfd\x18\xff\xfd\x20"), w("telnet", "", ""));
        assert_eq!(g(b"RFB 003.008\n"), w("vnc", "", ""));
        assert_eq!(g(b"hello"), None);
        assert_eq!(
            fingerprint("nginx/1.26.3 (Ubuntu)", true)
                .unwrap()
                .version
                .as_deref(),
            Some("1.26.3")
        );
    }
}
