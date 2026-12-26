//! Reads open ports from RustScan, Nmap, Masscan, or a plain list.
use crate::model::{Proto, Target};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::Value;
use std::{collections::BTreeSet, net::IpAddr};

/// A host as written in the input, before name resolution.
pub type Entry = (String, u16, Proto);

pub fn parse(text: &str) -> Result<Vec<Entry>> {
    let t = text.trim_start_matches('\u{feff}').trim();
    let mut out = BTreeSet::new();
    if t.starts_with('<') {
        nmap_xml(t, &mut out)?;
    } else if t.starts_with('{')
        || t.strip_prefix('[')
            .is_some_and(|r| r.trim_start().starts_with(['{', ']']))
    {
        match serde_json::from_str::<Value>(t) {
            Ok(v) => json(&v, &mut out),
            // One object per line (RustScan) or Masscan's trailing comma.
            Err(_) => {
                for l in t
                    .lines()
                    .map(|l| l.trim().trim_start_matches('[').trim_end_matches(','))
                {
                    if l.is_empty() || l == "]" {
                        continue;
                    }
                    json(
                        &serde_json::from_str(l)
                            .with_context(|| format!("bad JSON line: {l:.80}"))?,
                        &mut out,
                    );
                }
            }
        }
    } else {
        for (n, l) in t.lines().enumerate() {
            line(l, &mut out).with_context(|| format!("line {}", n + 1))?;
        }
    }
    if out.is_empty() {
        bail!("no open ports found in the input");
    }
    Ok(out.into_iter().collect())
}

/// Targets from the command line. The second list has the hosts given without a port.
pub fn targets(l: &[String]) -> Result<(Vec<Entry>, Vec<String>)> {
    let (mut with, mut without) = (vec![], vec![]);
    for t in l {
        match parse(t) {
            Ok(e) => with.extend(e),
            Err(_) if valid_host(t).is_ok() => without.push(valid_host(t)?),
            Err(_) if t.parse::<ipnet::IpNet>().is_ok() => bail!(
                "{t} is a network. Scan it with a port scanner first, and give the result with --input"
            ),
            Err(e) => return Err(e),
        }
    }
    Ok((with, without))
}

/// Ports as typed by a person: 22,80 or 161/udp.
pub fn ports(s: &str) -> Result<Vec<(u16, Proto)>> {
    let l = s
        .split(',')
        .filter(|p| !p.trim().is_empty())
        .map(port)
        .collect::<Result<BTreeSet<_>>>()?;
    if l.is_empty() {
        bail!("no ports given");
    }
    Ok(l.into_iter().collect())
}

fn proto(s: &str) -> Option<Proto> {
    match s.to_ascii_lowercase().as_str() {
        "tcp" => Some(Proto::Tcp),
        "udp" => Some(Proto::Udp),
        _ => None,
    }
}

fn port(s: &str) -> Result<(u16, Proto)> {
    let (p, pr) = s.trim().split_once('/').unwrap_or((s.trim(), "tcp"));
    let n: u16 = p.parse().with_context(|| format!("bad port '{s}'"))?;
    if n == 0 {
        bail!("port 0 is not valid");
    }
    Ok((
        n,
        proto(pr).with_context(|| format!("unknown protocol '{pr}'"))?,
    ))
}

fn valid_host(h: &str) -> Result<String> {
    let h = h.trim().trim_start_matches('[').trim_end_matches(']');
    if h.parse::<IpAddr>().is_ok()
        || (!h.is_empty()
            && h.len() < 254
            && !h.starts_with('-')
            && h.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)))
    {
        return Ok(h.to_string());
    }
    bail!("bad host '{h}'")
}

fn line(l: &str, out: &mut BTreeSet<Entry>) -> Result<()> {
    let l = l.split('#').next().unwrap().trim();
    if l.is_empty() {
        return Ok(());
    }
    // RustScan greppable: 10.0.0.1 -> [22,80]
    if let Some((h, ps)) = l.split_once("->") {
        for p in ps
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .split(',')
            .filter(|p| !p.trim().is_empty())
        {
            let (n, pr) = port(p)?;
            out.insert((valid_host(h)?, n, pr));
        }
        return Ok(());
    }
    // Nmap -oG
    if l.starts_with("Host:") {
        if let (Some(h), Some(ps)) = (l.split_whitespace().nth(1), l.split("Ports:").nth(1)) {
            for p in ps.split('\t').next().unwrap_or("").split(',') {
                let f: Vec<&str> = p.trim().split('/').collect();
                if f.len() > 2 && f[1] == "open" {
                    let (n, pr) = port(&format!("{}/{}", f[0], f[2]))?;
                    out.insert((valid_host(h)?, n, pr));
                }
            }
        }
        return Ok(());
    }
    // Masscan -oL: open tcp 80 10.0.0.1 1700000000
    let w: Vec<&str> = l.split_whitespace().collect();
    if w.len() >= 4 && w[0] == "open" {
        let (n, pr) = port(&format!("{}/{}", w[2], w[1]))?;
        out.insert((valid_host(w[3])?, n, pr));
        return Ok(());
    }
    // host:port[/udp], [v6]:port, or host:22,80
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let r =
        R.get_or_init(|| Regex::new(r"^(\[[0-9a-fA-F:.]+\]|[^\s:]+):([0-9,/a-zA-Z]+)$").unwrap());
    let c = r
        .captures(l)
        .with_context(|| format!("expected host:port, got '{l:.80}'"))?;
    for p in c[2].split(',').filter(|p| !p.is_empty()) {
        let (n, pr) = port(p)?;
        out.insert((valid_host(&c[1])?, n, pr));
    }
    Ok(())
}

fn json(v: &Value, out: &mut BTreeSet<Entry>) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| json(x, out)),
        Value::Object(o) => {
            let host = ["host", "ip", "address", "addr", "hostname"]
                .iter()
                .find_map(|k| o.get(*k)?.as_str());
            let Some(h) = host.and_then(|h| valid_host(h).ok()) else {
                return;
            };
            let own = o
                .get("protocol")
                .or(o.get("proto"))
                .and_then(|p| proto(p.as_str()?))
                .unwrap_or(Proto::Tcp);
            let mut add = |p: &Value| {
                let (n, pr) = match p {
                    Value::Number(n) => (n.as_u64(), own),
                    Value::String(s) => match port(s) {
                        Ok((n, pr)) => (Some(n as u64), pr),
                        Err(_) => return,
                    },
                    Value::Object(q) => {
                        let st = q
                            .get("status")
                            .or(q.get("state"))
                            .and_then(|s| s.as_str())
                            .unwrap_or("open");
                        if st != "open" {
                            return;
                        }
                        let pr = q
                            .get("proto")
                            .or(q.get("protocol"))
                            .and_then(|p| proto(p.as_str()?))
                            .unwrap_or(own);
                        (q.get("port").and_then(|p| p.as_u64()), pr)
                    }
                    _ => return,
                };
                if let Some(n @ 1..=65535) = n {
                    out.insert((h.clone(), n as u16, pr));
                }
            };
            for k in ["ports", "open_ports"] {
                if let Some(Value::Array(a)) = o.get(k) {
                    a.iter().for_each(&mut add);
                }
            }
            if let Some(p) = o.get("port") {
                add(p);
            }
        }
        _ => {}
    }
}

fn nmap_xml(t: &str, out: &mut BTreeSet<Entry>) -> Result<()> {
    let opt = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let d = roxmltree::Document::parse_with_options(t, opt).context("bad Nmap XML")?;
    for h in d.descendants().filter(|n| n.has_tag_name("host")) {
        let Some(ip) = h
            .children()
            .find(|n| n.has_tag_name("address") && n.attribute("addrtype") != Some("mac"))
            .and_then(|n| n.attribute("addr"))
        else {
            continue;
        };
        for p in h.descendants().filter(|n| n.has_tag_name("port")) {
            let open = p
                .children()
                .any(|s| s.has_tag_name("state") && s.attribute("state") == Some("open"));
            if let (true, Some(n), Some(pr)) = (
                open,
                p.attribute("portid"),
                p.attribute("protocol").and_then(proto),
            ) {
                out.insert((valid_host(ip)?, n.parse()?, pr));
            }
        }
    }
    Ok(())
}

/// Resolve names. Every address of a name is scanned, not only the first.
pub async fn resolve(entries: Vec<Entry>, exclude: &[ipnet::IpNet]) -> (Vec<Target>, Vec<String>) {
    let (mut out, mut notes) = (BTreeSet::new(), vec![]);
    let mut cache: std::collections::HashMap<String, Vec<IpAddr>> = Default::default();
    for (h, port, proto) in entries {
        if !cache.contains_key(&h) {
            let ips = match h.parse::<IpAddr>() {
                Ok(i) => vec![i],
                Err(_) => match tokio::net::lookup_host((h.as_str(), 0)).await {
                    Ok(a) => a.map(|s| s.ip()).collect(),
                    Err(e) => {
                        notes.push(format!("{h}: not scanned, name did not resolve ({e})"));
                        vec![]
                    }
                },
            };
            let (skip, keep): (Vec<_>, Vec<_>) = ips
                .into_iter()
                .partition(|i| exclude.iter().any(|n| n.contains(i)));
            for i in skip {
                notes.push(format!("{h} ({i}): not scanned, excluded"));
            }
            cache.insert(h.clone(), keep);
        }
        for ip in &cache[&h] {
            out.insert(Target {
                host: h.clone(),
                ip: *ip,
                port,
                proto,
            });
        }
    }
    (out.into_iter().collect(), notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Proto::*;

    #[test]
    fn formats() {
        let want = vec![
            ("10.0.0.1".to_string(), 22, Tcp),
            ("10.0.0.1".to_string(), 80, Tcp),
        ];
        for t in [
            "10.0.0.1 -> [22,80]",
            "10.0.0.1:22\n10.0.0.1:80 # web",
            "10.0.0.1:22,80",
            "Host: 10.0.0.1 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///, 81/closed/tcp//x///\tIgnored: 3",
            "#masscan\nopen tcp 22 10.0.0.1 1\nopen tcp 80 10.0.0.1 1",
            r#"[{"ip":"10.0.0.1","ports":[{"port":22,"proto":"tcp","status":"open"}]},
{"ip":"10.0.0.1","ports":[{"port":80,"proto":"tcp","status":"open"}]},
]"#,
            "{\"ip\":\"10.0.0.1\",\"ports\":[22,80]}\n{\"ip\":\"10.0.0.1\",\"ports\":[]}",
            r#"<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/></port><port protocol="tcp" portid="80"><state state="open"/></port>
<port protocol="tcp" portid="99"><state state="filtered"/></port></ports></host></nmaprun>"#,
        ] {
            assert_eq!(parse(t).unwrap(), want, "{t}");
        }
        assert_eq!(
            parse("[::1]:161/udp").unwrap(),
            vec![("::1".to_string(), 161, Udp)]
        );
    }

    #[test]
    fn hosts_without_ports() {
        let f = |l: &[&str]| targets(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let (with, without) = f(&["10.0.0.1:22", "10.0.0.2", "a.lab", "fe80::1", "[::1]"]).unwrap();
        assert_eq!(with, [("10.0.0.1".to_string(), 22, Tcp)]);
        assert_eq!(without, ["10.0.0.2", "a.lab", "fe80::1", "::1"]);
        for t in ["10.0.0.0/24", "10.0.0.1:", "10.0.0.1:x", "-oN", "a;b", ""] {
            assert!(f(&[t]).is_err(), "{t}");
        }
    }

    #[test]
    fn rejects() {
        for t in [
            "",
            "hello",
            "10.0.0.1:0",
            "10.0.0.1:99999",
            "a;b:22",
            "-x:22",
        ] {
            assert!(parse(t).is_err(), "{t}");
        }
    }
}
