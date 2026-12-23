//! SSH: algorithms, host key and offered login methods.
use super::Rd;
use crate::{
    engine::Ctx,
    model::{clean_bytes, hex, sha256},
    net::Conn,
};
use anyhow::{Context, Result, bail};
use russh::{client, keys::PublicKeyBase64};
use std::sync::{Arc, Mutex};

const WEAK_KEX: &[&str] = &[
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "gss-group1-sha1",
    "rsa1024-sha1",
];
const WEAK_KEY: &[&str] = &["ssh-dss", "ssh-rsa"];
const WEAK_MAC: &[&str] = &["hmac-md5", "hmac-sha1-96", "umac-32", "none"];

fn weak_cipher(c: &str) -> bool {
    c.contains("3des")
        || c.contains("arcfour")
        || c.contains("blowfish")
        || c.contains("cast128")
        || c == "none"
        || c == "des-cbc"
}

fn lists(b: &[u8]) -> Option<Vec<Vec<String>>> {
    // packet length, padding length, message 20, 16 byte cookie, then ten name lists
    if *b.get(5)? != 20 {
        return None;
    }
    let r = Rd(b);
    let mut o = 22;
    let mut out = vec![];
    for _ in 0..8 {
        let n = r.b32(o)? as usize;
        out.push(
            clean_bytes(r.at(o + 4, n)?, 4000)
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
        );
        o += 4 + n;
    }
    Some(out)
}

async fn kexinit(mut c: Conn) -> Result<Vec<Vec<String>>> {
    c.send(b"SSH-2.0-PortHound\r\n").await?;
    for _ in 0..20 {
        if c.line().await?.starts_with("SSH-") {
            let mut h = c.exact(4).await?;
            let n = Rd(&h).b32(0).unwrap() as usize;
            if n > 35000 {
                bail!("bad SSH packet");
            }
            h.extend(c.exact(n).await?);
            return lists(&h).context("bad SSH key exchange");
        }
    }
    bail!("no SSH greeting")
}

#[derive(Clone, Default)]
struct Key(Arc<Mutex<Option<(String, Vec<u8>)>>>);
impl client::Handler for Key {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        k: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = k {
            *self.0.lock().unwrap() = Some((key.algorithm().to_string(), key.public_key_bytes()));
        }
        Ok(true) // we record the key and never send a secret
    }
}

/// One password login. Used only for well-known default passwords.
pub async fn password(c: &Ctx, user: &str, pw: &str) -> Result<bool> {
    let (s, _permits) = c.conn().await?.into_parts();
    let r = tokio::time::timeout(c.net.timeout() * 3, async {
        let mut h =
            client::connect_stream(Arc::new(client::Config::default()), s, Key::default()).await?;
        h.authenticate_password(user, pw).await
    })
    .await
    .context("SSH login test timed out")??;
    Ok(matches!(r, client::AuthResult::Success))
}

pub async fn run(c: &Ctx) -> Result<()> {
    let l = kexinit(c.conn().await?).await?;
    let weak = |v: &[String], w: &[&str]| {
        v.iter()
            .filter(|a| w.contains(&a.trim_end_matches("@openssh.com").trim_end_matches("-etm")))
            .cloned()
            .collect::<Vec<_>>()
    };
    c.set("ssh.kex", l[0].clone());
    c.set("ssh.host_key_types", l[1].clone());
    c.set("ssh.ciphers", l[3].clone());
    c.set("ssh.macs", l[5].clone());
    c.set("ssh.weak_kex", weak(&l[0], WEAK_KEX));
    c.set("ssh.weak_host_keys", weak(&l[1], WEAK_KEY));
    c.set(
        "ssh.weak_ciphers",
        l[3].iter()
            .filter(|x| weak_cipher(x))
            .cloned()
            .collect::<Vec<_>>(),
    );
    c.set("ssh.weak_macs", weak(&l[5], WEAK_MAC));

    let (s, _permits) = c.conn().await?.into_parts();
    let key = Key::default();
    let cfg = Arc::new(client::Config::default());
    let limit = c.net.timeout() * 3;
    let r = tokio::time::timeout(limit, async {
        let mut h = client::connect_stream(cfg, s, key.clone()).await?;
        // "none" is the standard way to ask which login methods exist.
        h.authenticate_none("porthound").await
    })
    .await;
    if let Some((alg, k)) = key.0.lock().unwrap().take() {
        c.set("ssh.host_key", format!("{alg} SHA256:{}", hex(&sha256(&k))));
    }
    match r
        .context("SSH login method test timed out")?
        .context("SSH login method test")?
    {
        client::AuthResult::Success => c.set("ssh.no_login_needed", true),
        client::AuthResult::Failure {
            remaining_methods, ..
        } => {
            let m: Vec<String> = remaining_methods
                .iter()
                .map(|m| <&str>::from(m).to_string())
                .collect();
            c.set("ssh.no_login_needed", false);
            c.set(
                "ssh.password_login",
                m.iter()
                    .any(|x| x == "password" || x == "keyboard-interactive"),
            );
            c.set("ssh.auth_methods", m);
        }
    }
    Ok(())
}
