//! What only a view of the whole network can show.
use crate::model::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn place(p: &PortResult) -> String {
    format!("{}:{}", p.ip, p.port)
}

fn finding(
    check: &str,
    key: &str,
    title: String,
    severity: Severity,
    description: &str,
    fix: &str,
    evidence: Value,
) -> Finding {
    Finding {
        id: finding_id(&[check, key]),
        check: check.into(),
        title,
        severity,
        certainty: Certainty::Confirmed,
        host: "network".into(),
        ip: None,
        port: None,
        proto: None,
        service: String::new(),
        description: description.into(),
        fix: fix.into(),
        evidence: evidence
            .as_object()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect(),
        references: vec![],
        cves: vec![],
    }
}

pub fn run(ports: &[PortResult]) -> Vec<Finding> {
    let mut out = vec![];
    let text = |p: &PortResult, k: &str| p.facts.get(k).and_then(|v| v.as_str()).map(String::from);

    // One SSH host key on several machines.
    let mut keys: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for p in ports {
        if let Some(k) = text(p, "ssh.host_key") {
            keys.entry(k)
                .or_default()
                .insert(p.ip.to_string(), place(p));
        }
    }
    for (k, h) in keys.into_iter().filter(|(_, h)| h.len() > 1) {
        out.push(finding("network-ssh-key-reuse", &k, format!("{} hosts share one SSH host key", h.len()), Severity::Medium,
            "Anyone who controls one of these machines can impersonate the others. This often comes from cloned disk images. If the addresses belong to one machine, this is expected.",
            "Generate new host keys on each machine.", json!({"host_key": k, "hosts": h.into_values().collect::<Vec<_>>()})));
    }

    // A domain map, and machines in it that allow relayed SMB logins.
    let mut domains: BTreeMap<String, [BTreeSet<String>; 3]> = BTreeMap::new();
    let dc: BTreeSet<_> = ports
        .iter()
        .filter(|p| p.facts.get("windows.domain_controller") == Some(&json!(true)))
        .map(|p| p.ip)
        .collect();
    for p in ports {
        let Some(d) = text(p, "windows.dns_domain").filter(|d| d.contains('.')) else {
            continue;
        };
        let own = text(p, "windows.dns_computer").is_some_and(|c| c.eq_ignore_ascii_case(&d));
        if own {
            continue; // a stand-alone machine reports itself as its domain
        }
        let e = domains.entry(d.to_lowercase()).or_default();
        e[0].insert(p.ip.to_string());
        if dc.contains(&p.ip) {
            e[1].insert(p.ip.to_string());
        }
        if p.facts.get("smb.signing_required") == Some(&json!(false)) {
            e[2].insert(p.ip.to_string());
        }
    }
    for (d, [all, dcs, weak]) in domains {
        out.push(finding(
            "network-domain-map",
            &d,
            format!("Windows domain {d} found"),
            Severity::Info,
            "These hosts named the domain before any login.",
            "No action needed if these hosts are meant to be reachable from where the scan ran.",
            json!({"domain": d, "hosts": all, "domain_controllers": dcs}),
        ));
        if weak.len() > 1 {
            out.push(finding("network-smb-relay", &d, format!("{} hosts in {d} accept unsigned SMB", weak.len()), Severity::Medium,
                "An attacker inside the network can relay a captured login from one machine to any of these.",
                "Require SMB signing on every host through Group Policy.", json!({"domain": d, "hosts": weak})));
        }
    }

    // One certificate on many machines means one private key on many machines.
    let mut certs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for p in ports {
        if let Some(k) = text(p, "tls.cert_sha256") {
            certs
                .entry(k)
                .or_default()
                .insert(p.ip.to_string(), place(p));
        }
    }
    for (k, h) in certs.into_iter().filter(|(_, h)| h.len() > 1) {
        out.push(finding("network-tls-key-reuse", &k, format!("{} hosts share one TLS certificate", h.len()), Severity::Low,
            "All of them hold the same private key. If one is broken into, traffic to the others can be read or faked. This is normal for a load-balanced service.",
            "Give each machine or service its own certificate.", json!({"certificate_sha256": k, "hosts": h.into_values().collect::<Vec<_>>()})));
    }

    // Facts that matter more when many hosts share them.
    let yes = |p: &PortResult, k: &str| p.facts.get(k) == Some(&json!(true));
    let group = |f: &dyn Fn(&PortResult) -> bool| {
        ports
            .iter()
            .filter(|p| f(p))
            .map(place)
            .collect::<BTreeSet<_>>()
    };
    let logins = group(&|p| yes(p, "default_login.found"));
    if logins.len() > 1 {
        out.push(finding("network-default-logins", "all", format!("{} services accept a default login", logins.len()), Severity::Critical,
            "Default logins on several services suggest that new systems go live without a password change.",
            "Change these passwords, and add a password change to the setup steps for new systems.", json!({"services": logins})));
    }
    let clear = group(&|p| {
        p.service.name == "telnet"
            || yes(p, "ftp.anonymous") && p.facts.get("ftp.tls") == Some(&json!(false))
            || p.facts.get("ldap.starttls") == Some(&json!(false)) && !p.service.tls
            || (matches!(
                p.service.name.as_str(),
                "ftp" | "imap" | "pop3" | "mysql" | "postgresql"
            ) && p.facts.get("tls.offered") == Some(&json!(false))
                && !p.service.tls)
    });
    if clear.len() > 1 {
        out.push(finding("network-cleartext", "all", format!("{} services offer no encryption", clear.len()), Severity::Medium,
            "Anyone who can watch this network can read what is sent to these services, including passwords.",
            "Turn on TLS, or replace the service with an encrypted one.", json!({"services": clear})));
    }

    // A chain: names from one service make password guessing on another easier.
    for dc in &dc {
        let on: Vec<&PortResult> = ports.iter().filter(|p| p.ip == *dc).collect();
        let names = on
            .iter()
            .any(|p| yes(p, "smb.null_accounts_readable") || yes(p, "ldap.anonymous_read"));
        let lockout = on.iter().find_map(|p| {
            ["windows.lockout_threshold", "ad.lockout_threshold"]
                .iter()
                .find_map(|k| p.facts.get(*k)?.as_i64())
        });
        if names && lockout == Some(0) {
            out.push(finding("network-password-guessing", &dc.to_string(), "Domain accounts can be listed and guessed without limit".into(), Severity::High,
                "The domain controller lists accounts without a login, and never locks an account after wrong passwords.",
                "Block anonymous access to accounts, and set an account lockout threshold.", json!({"domain_controller": dc.to_string(), "lockout_threshold": 0})));
        }
    }

    // Clock differences break Kerberos and make logs hard to compare.
    let times: Vec<(String, i64)> = ports
        .iter()
        .filter(|p| dc.contains(&p.ip))
        .filter_map(|p| Some((p.ip.to_string(), p.facts.get("smb.server_time")?.as_i64()?)))
        .collect();
    if let (Some(a), Some(b)) = (
        times.iter().min_by_key(|t| t.1),
        times.iter().max_by_key(|t| t.1),
    ) {
        // The scan itself takes time, so only a large gap means something.
        if b.1 - a.1 > 3600 {
            out.push(finding(
                "network-clock-difference",
                "dc",
                "Domain controllers disagree about the time".into(),
                Severity::Low,
                "Kerberos logins fail when clocks differ by more than five minutes.",
                "Fix time synchronisation on these servers.",
                json!({"earliest": a, "latest": b}),
            ));
        }
    }

    // The same product on different versions usually means missed updates.
    let mut versions: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for p in ports {
        if let (Some(n), Some(v)) = (&p.service.product, &p.service.version) {
            versions
                .entry(n.clone())
                .or_default()
                .entry(v.clone())
                .or_default()
                .insert(place(p));
        }
    }
    for (n, v) in versions.into_iter().filter(|(_, v)| v.len() > 1) {
        out.push(finding("network-version-spread", &n, format!("{n} runs in {} different versions", v.len()), Severity::Info,
            "Different versions of one product on a network often mean that some machines missed updates.",
            "Check whether the older ones should be updated.", json!({"product": n, "versions": v})));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(ip: &str, facts: Value) -> PortResult {
        PortResult {
            host: ip.into(),
            ip: ip.parse().unwrap(),
            port: 445,
            proto: Proto::Tcp,
            responded: true,
            service: Default::default(),
            facts: facts.as_object().unwrap().clone().into_iter().collect(),
            checks: vec![],
        }
    }
    #[test]
    fn combines_hosts() {
        let a = json!({"windows.dns_domain":"corp.local","smb.signing_required":false,"ssh.host_key":"k"});
        let ids = |v: Vec<Finding>| v.into_iter().map(|f| f.check).collect::<Vec<_>>();
        assert_eq!(
            ids(run(&[p("10.0.0.1", a.clone()), p("10.0.0.2", a.clone())])),
            [
                "network-ssh-key-reuse",
                "network-domain-map",
                "network-smb-relay"
            ]
        );
        assert_eq!(
            ids(run(&[p("10.0.0.1", a.clone()), p("10.0.0.1", a)])),
            ["network-domain-map"]
        );
        let dc = json!({"windows.domain_controller":true,"smb.null_accounts_readable":true,"windows.lockout_threshold":0});
        assert_eq!(
            ids(run(&[p("10.0.0.1", dc)])),
            ["network-password-guessing"]
        );
        let d = json!({"default_login.found":true});
        assert_eq!(
            ids(run(&[p("10.0.0.1", d.clone()), p("10.0.0.2", d)])),
            ["network-default-logins"]
        );
        assert!(
            run(&[p(
                "10.0.0.1",
                json!({"windows.dns_domain":"pc.local","windows.dns_computer":"PC.local"})
            )])
            .is_empty()
        );
    }
}
