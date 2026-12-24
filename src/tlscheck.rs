//! TLS versions, weak ciphers and certificate facts, for any service.
use crate::{
    engine::Ctx,
    model::{clean, hex, now, sha256},
    net::Conn,
    proto::{Rd, databases, ldap, rdp, text},
};
use anyhow::{Result, bail};
use x509_parser::prelude::*;

/// Does this service upgrade to TLS in the middle of its own protocol?
fn upgrades(name: &str) -> bool {
    matches!(
        name,
        "smtp" | "ftp" | "imap" | "pop3" | "postgresql" | "ldap" | "rdp"
    )
}

async fn ready(c: &Ctx) -> Result<Conn> {
    let mut k = c.raw().await?;
    let s = c.service();
    if !s.tls {
        match s.name.as_str() {
            "postgresql" => databases::postgres_starttls(&mut k).await?,
            "ldap" => ldap::starttls(&mut k).await?,
            "rdp" => rdp::starttls(&mut k).await?,
            n => text::starttls(&mut k, n).await?,
        }
    }
    Ok(k)
}

const WEAK: &[(u16, &str)] = &[
    (0x0000, "NULL"),
    (0x0001, "RSA_NULL_MD5"),
    (0x0002, "RSA_NULL_SHA"),
    (0x003b, "RSA_NULL_SHA256"),
    (0xc010, "ECDHE_RSA_NULL_SHA"),
    (0xc006, "ECDHE_ECDSA_NULL_SHA"),
    (0xc015, "ECDH_anon_NULL_SHA"),
    (0x0003, "RSA_EXPORT_RC4_40_MD5"),
    (0x0006, "RSA_EXPORT_RC2_40_MD5"),
    (0x0008, "RSA_EXPORT_DES40_SHA"),
    (0x0014, "DHE_RSA_EXPORT_DES40_SHA"),
    (0x0004, "RSA_RC4_128_MD5"),
    (0x0005, "RSA_RC4_128_SHA"),
    (0xc007, "ECDHE_ECDSA_RC4_128_SHA"),
    (0xc011, "ECDHE_RSA_RC4_128_SHA"),
    (0x0009, "RSA_DES_SHA"),
    (0x0015, "DHE_RSA_DES_SHA"),
    (0x000a, "RSA_3DES_SHA"),
    (0x0016, "DHE_RSA_3DES_SHA"),
    (0xc008, "ECDHE_ECDSA_3DES_SHA"),
    (0xc012, "ECDHE_RSA_3DES_SHA"),
    (0x0018, "DH_anon_RC4_128_MD5"),
    (0x001b, "DH_anon_3DES_SHA"),
    (0x0034, "DH_anon_AES_128_SHA"),
    (0x003a, "DH_anon_AES_256_SHA"),
    (0xc018, "ECDH_anon_AES_128_SHA"),
    (0xc019, "ECDH_anon_AES_256_SHA"),
];
const COMMON: &[u16] = &[
    0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc014, 0xc009, 0xc00a, 0xcca8, 0xcca9, 0x009e, 0x009f,
    0x0033, 0x0039, 0x002f, 0x0035, 0x009c, 0x009d, 0x003c, 0x003d, 0x000a, 0x0005, 0x0004,
];

fn hello(version: u16, ciphers: &[u16], host: &str) -> Vec<u8> {
    let mut b = version.to_be_bytes().to_vec();
    b.extend(rand::random::<[u8; 32]>());
    b.push(0);
    b.extend((ciphers.len() as u16 * 2).to_be_bytes());
    ciphers.iter().for_each(|c| b.extend(c.to_be_bytes()));
    b.extend([1, 0]);
    let mut e = vec![];
    if version > 0x0300 {
        let mut ext = |t: u16, d: &[u8]| {
            e.extend(t.to_be_bytes());
            e.extend((d.len() as u16).to_be_bytes());
            e.extend(d);
        };
        if host.parse::<std::net::IpAddr>().is_err() {
            let n = host.as_bytes();
            let l = n.len() as u16;
            ext(
                0,
                &[&(l + 3).to_be_bytes()[..], &[0], &l.to_be_bytes(), n].concat(),
            );
        }
        ext(10, &[0, 8, 0, 29, 0, 23, 0, 24, 0, 25]);
        ext(11, &[1, 0]);
        if version == 0x0303 {
            ext(
                13,
                &[
                    0, 22, 4, 3, 5, 3, 6, 3, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 2, 1, 2, 3,
                ],
            );
        }
        b.extend((e.len() as u16).to_be_bytes());
        b.extend(e);
    }
    let mut h = vec![1, 0];
    h.extend((b.len() as u16).to_be_bytes());
    h.extend(b);
    let mut r = vec![22, 3, if version == 0x0300 { 0 } else { 1 }];
    r.extend((h.len() as u16).to_be_bytes());
    r.extend(h);
    r
}

/// Some((version, cipher)) when the server accepts, None when it refuses.
async fn offer(c: &Ctx, version: u16, ciphers: &[u16]) -> Result<Option<(u16, u16)>> {
    let mut k = ready(c).await?;
    k.send(&hello(version, ciphers, &c.t.host)).await?;
    let h = match k.exact(5).await {
        Ok(h) => h,
        Err(e) if e.to_string().contains("timed out") => return Err(e),
        Err(_) => return Ok(None), // closed the connection: refused
    };
    match h[0] {
        22 => {
            let b = k.exact(Rd(&h).b16(3).unwrap() as usize).await?;
            let r = Rd(&b);
            if r.u8(0) != Some(2) {
                bail!("unexpected TLS message");
            }
            let sid = r.u8(38).unwrap_or(0) as usize;
            Ok(r.b16(4).zip(r.b16(39 + sid)))
        }
        21 => Ok(None),
        _ => bail!("not TLS"),
    }
}

pub async fn run(c: &Ctx) -> Result<()> {
    let s = c.service();
    // No upgrade offered is a normal answer, and the module reports it.
    let offered = s.tls || (upgrades(&s.name) && ready(c).await.is_ok());
    c.set("tls.offered", offered);
    if !offered {
        return Ok(());
    }
    let mut versions = vec![];
    let mut asked = true;
    for (v, n) in [
        (0x0300, "SSL 3.0"),
        (0x0301, "TLS 1.0"),
        (0x0302, "TLS 1.1"),
        (0x0303, "TLS 1.2"),
    ] {
        match offer(c, v, COMMON).await {
            Ok(Some((got, _))) if got == v => versions.push(n),
            Ok(_) => {}
            Err(_) => asked = false,
        }
    }
    if asked {
        c.set(
            "tls.legacy_versions",
            versions
                .iter()
                .filter(|v| **v != "TLS 1.2")
                .copied()
                .collect::<Vec<_>>(),
        );
    }
    // Ask again without the cipher just chosen, until the server has no weak one left.
    let mut left: Vec<u16> = WEAK.iter().map(|w| w.0).collect();
    let mut weak = vec![];
    let mut done = false;
    let v = if versions.is_empty() || versions.contains(&"TLS 1.2") {
        0x0303
    } else {
        0x0301
    };
    while !left.is_empty() {
        match offer(c, v, &left).await {
            Ok(Some((_, x))) if left.contains(&x) => {
                left.retain(|c| *c != x);
                weak.push(WEAK.iter().find(|w| w.0 == x).unwrap().1);
            }
            Ok(_) => {
                done = true;
                break;
            }
            Err(_) => break,
        }
    }
    if done || !weak.is_empty() {
        c.set("tls.weak_ciphers", weak);
    }
    let k = match ready(c).await?.tls(&c.t.host).await {
        Ok(k) => k,
        Err(e) => {
            c.set("tls.versions", versions);
            bail!("certificate not read: {e}");
        }
    };
    if let Some(der) = k.certs.first() {
        certificate(c, der);
    }
    if k.tls13 {
        versions.push("TLS 1.3");
    }
    c.set("tls.versions", versions);
    Ok(())
}

fn certificate(c: &Ctx, der: &[u8]) {
    c.set("tls.cert_sha256", hex(&sha256(der)));
    let Ok((_, x)) = X509Certificate::from_der(der) else {
        return;
    };
    let t = now() as i64;
    let end = x.validity().not_after.timestamp();
    c.set("tls.cert_subject", clean(&x.subject().to_string(), 300));
    c.set("tls.cert_issuer", clean(&x.issuer().to_string(), 300));
    c.set("tls.cert_expires", end);
    c.set("tls.cert_days_left", (end - t).div_euclid(86400));
    c.set("tls.cert_expired", end < t);
    c.set("tls.cert_self_signed", x.subject() == x.issuer());
    let alg = x.signature_algorithm.algorithm.to_id_string();
    c.set(
        "tls.cert_weak_signature",
        [
            "1.2.840.113549.1.1.4",
            "1.2.840.113549.1.1.5",
            "1.2.840.10045.4.1",
        ]
        .contains(&alg.as_str()),
    );
    let mut names = vec![];
    if let Ok(Some(s)) = x.subject_alternative_name() {
        for n in s.value.general_names.iter().take(50) {
            if let GeneralName::DNSName(d) = n {
                names.push(clean(d, 255).to_lowercase());
            }
        }
    }
    if let Ok(x509_parser::public_key::PublicKey::RSA(k)) = x.public_key().parsed() {
        c.set("tls.cert_rsa_bits", k.key_size());
    }
    // Only a name the user gave can be compared with the certificate.
    let h = c.t.host.to_lowercase();
    if h.parse::<std::net::IpAddr>().is_err() && !names.is_empty() {
        let ok = names.iter().any(|n| {
            *n == h
                || n.strip_prefix("*.")
                    .is_some_and(|d| h.split_once('.').is_some_and(|(_, r)| r == d))
        });
        c.set("tls.cert_name_matches", ok);
    }
    c.set("tls.cert_names", names);
}
