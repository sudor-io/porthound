//! Tries a few well-known default logins. Intrusive: it runs only with --intrusive.
//! At most three tries per service, one at a time, so accounts are not locked.
use crate::{
    crypto,
    engine::Ctx,
    model::hex,
    net::Conn,
    proto::{Rd, databases as db, http, text},
};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::time::Duration;

const SSH: &[(&str, &str)] = &[("root", "root"), ("admin", "admin"), ("pi", "raspberry")];
const FTP: &[(&str, &str)] = &[("admin", "admin"), ("root", "root"), ("ftp", "ftp")];
const MYSQL: &[(&str, &str)] = &[("root", ""), ("root", "root"), ("admin", "admin")];
const POSTGRES: &[(&str, &str)] = &[("postgres", "postgres"), ("postgres", "password")];
const REDIS: &[(&str, &str)] = &[("", "foobared"), ("", "redis"), ("", "password")];
const MQTT: &[(&str, &str)] = &[("admin", "admin"), ("guest", "guest")];
const VNC: &[(&str, &str)] = &[("", "password"), ("", "vnc")];
const WEB: &[(&str, &str)] = &[("admin", "admin"), ("admin", "password")];
const ELASTIC: &[(&str, &str)] = &[("elastic", "changeme")];

/// Sets `default_login.found`. Leaves it unset when no try got a clear answer.
pub async fn run(c: &Ctx) -> Option<Result<()>> {
    let (name, f) = (c.service().name, c.facts());
    let no = |k: &str| f.get(k) == Some(&false.into());
    let (list, useful) = match name.as_str() {
        "ssh" => (SSH, f.get("ssh.password_login") == Some(&true.into())),
        "ftp" => (FTP, true),
        "mysql" => (MYSQL, no("mysql.host_blocked")),
        "postgresql" => (POSTGRES, no("postgresql.no_password")),
        "redis" => (REDIS, no("redis.no_auth")),
        "mqtt" => (MQTT, no("mqtt.anonymous")),
        "vnc" => (
            VNC,
            no("vnc.no_auth") && f.get("vnc.classic_auth") == Some(&true.into()),
        ),
        "http" | "couchdb" => (WEB, f.get("http.basic_login") == Some(&true.into())),
        "elasticsearch" => (ELASTIC, no("elasticsearch.no_auth")),
        _ => return None,
    };
    if !useful {
        c.set("default_login.found", false); // there is no password login to try
        return Some(Ok(()));
    }
    for (i, (user, pw)) in list.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        match attempt(c, &name, user, pw).await {
            Ok(true) => {
                c.set("default_login.found", true);
                c.set(
                    "default_login.user",
                    if user.is_empty() {
                        "(no user name)"
                    } else {
                        user
                    },
                );
                c.set("default_login.password_empty", pw.is_empty());
                return Some(Ok(()));
            }
            Ok(false) => {}
            Err(e) => return Some(Err(e.context("default login test"))),
        }
    }
    c.set("default_login.found", false);
    Some(Ok(()))
}

async fn attempt(c: &Ctx, name: &str, user: &str, pw: &str) -> Result<bool> {
    match name {
        "ssh" => crate::proto::ssh::password(c, user, pw).await,
        "ftp" => ftp(c, user, pw).await,
        "mysql" => mysql(c, user, pw).await,
        "postgresql" => postgres(c, user, pw).await,
        "redis" => Ok(db::redis_command(&mut c.conn().await?, &["AUTH", pw])
            .await?
            .0),
        "mqtt" => mqtt(c, user, pw).await,
        "vnc" => vnc(c, pw).await,
        _ => {
            let h = (
                "Authorization".to_string(),
                format!("Basic {}", B64.encode(format!("{user}:{pw}"))),
            );
            let path = if name == "couchdb" { "/_all_dbs" } else { "/" };
            let s = http::request(c.conn().await?, "GET", &c.t.host, path, &[h])
                .await?
                .status;
            match s {
                200..=399 => Ok(true),
                401 | 403 => Ok(false),
                _ => bail!("the web server answered {s}"),
            }
        }
    }
}

async fn ftp(c: &Ctx, user: &str, pw: &str) -> Result<bool> {
    let mut k = c.conn().await?;
    text::reply(&mut k).await?;
    let mut n = text::cmd(&mut k, &format!("USER {user}")).await?.0;
    if n == 331 {
        n = text::cmd(&mut k, &format!("PASS {pw}")).await?.0;
    }
    match n {
        230 | 232 => Ok(true),
        500..=599 => Ok(false),
        _ => bail!("the FTP server answered {n}"),
    }
}

async fn mysql_packet(k: &mut Conn) -> Result<(u8, Vec<u8>)> {
    let h = k.exact(4).await?;
    Ok((
        h[3],
        k.exact(h[0] as usize | (h[1] as usize) << 8 | (h[2] as usize) << 16)
            .await?,
    ))
}

fn mysql_scramble(plugin: &str, pw: &str, salt: &[u8]) -> Option<Vec<u8>> {
    let mix = |a: Vec<u8>, b: Vec<u8>| a.iter().zip(b).map(|(x, y)| x ^ y).collect();
    if pw.is_empty() {
        return Some(vec![]);
    }
    match plugin {
        "mysql_native_password" => {
            let h = crypto::sha1(pw.as_bytes());
            Some(mix(
                h.clone(),
                crypto::sha1(&[salt, &crypto::sha1(&h)].concat()),
            ))
        }
        "caching_sha2_password" => {
            let s = crate::model::sha256;
            let h = s(pw.as_bytes());
            Some(mix(h.clone(), s(&[&s(&h)[..], salt].concat())))
        }
        _ => None,
    }
}

async fn mysql(c: &Ctx, user: &str, pw: &str) -> Result<bool> {
    let mut k = c.raw().await?;
    let (_, p) = mysql_packet(&mut k).await?;
    if p.first() != Some(&10) {
        bail!("the server refuses this address");
    }
    let end = p.iter().position(|x| *x == 0).context("bad greeting")?;
    let r = Rd(&p);
    let mut salt = r.at(end + 5, 8).context("short greeting")?.to_vec();
    salt.extend(r.at(end + 32, 12).context("old login method")?);
    let plugin = p
        .get(end + 45..)
        .and_then(|x| x.split(|b| *b == 0).next())
        .map(|x| String::from_utf8_lossy(x).into_owned())
        .filter(|x| !x.is_empty())
        .unwrap_or("mysql_native_password".into());
    let auth = mysql_scramble(&plugin, pw, &salt)
        .with_context(|| format!("login method {plugin} is not supported"))?;
    let mut m = 0x0008_8201u32.to_le_bytes().to_vec(); // 4.1 protocol, secure login, plugin names
    m.extend(0x0100_0000u32.to_le_bytes());
    m.push(45);
    m.extend([0; 23]);
    m.extend(user.as_bytes());
    m.push(0);
    m.push(auth.len() as u8);
    m.extend(auth);
    m.extend(plugin.as_bytes());
    m.push(0);
    let send = |seq: u8, m: Vec<u8>| [&(m.len() as u32).to_le_bytes()[..3], &[seq], &m].concat();
    k.send(&send(1, m)).await?;
    for _ in 0..4 {
        let (seq, p) = mysql_packet(&mut k).await?;
        match (p.first(), p.get(1)) {
            (Some(0), _) => return Ok(true),
            (Some(0xff), _) => match Rd(&p).u16(1) {
                Some(1045 | 1698 | 1251) => return Ok(false),
                n => bail!("the server answered with error {}", n.unwrap_or(0)),
            },
            (Some(0xfe), Some(_)) => {
                let mut f = p[1..].split(|b| *b == 0);
                let plugin = String::from_utf8_lossy(f.next().unwrap_or_default()).into_owned();
                let salt = p.get(1 + plugin.len() + 1..).unwrap_or_default();
                let a = mysql_scramble(&plugin, pw, salt.strip_suffix(&[0]).unwrap_or(salt))
                    .with_context(|| format!("login method {plugin} is not supported"))?;
                k.send(&send(seq + 1, a)).await?;
            }
            (Some(1), Some(3)) => {} // the next packet says OK
            (Some(1), Some(4)) => bail!("the server wants this login over TLS"),
            _ => bail!("unexpected MySQL reply"),
        }
    }
    bail!("unexpected MySQL reply")
}

async fn postgres(c: &Ctx, user: &str, pw: &str) -> Result<bool> {
    let mut k = c.raw().await?;
    if c.facts().get("postgresql.tls") == Some(&true.into()) {
        db::postgres_starttls(&mut k).await?;
        k = k.tls(&c.t.host).await?;
    }
    k.send(&db::startup()).await?;
    let send = |t: u8, b: &[u8]| [&[t][..], &(b.len() as u32 + 4).to_be_bytes(), b].concat();
    let mut proof = None;
    let nonce = B64.encode(rand::random::<[u8; 18]>());
    for _ in 0..6 {
        let (t, b) = db::pg_message(&mut k).await?;
        let kind = Rd(&b).b32(0);
        match (t, kind) {
            (b'R', Some(0)) => return Ok(true),
            (b'R', Some(3)) => k.send(&send(b'p', format!("{pw}\0").as_bytes())).await?,
            (b'R', Some(5)) => {
                let inner = hex(&crypto::md5(format!("{pw}{user}").as_bytes()));
                let h = hex(&crypto::md5(
                    &[inner.as_bytes(), b.get(4..8).context("short reply")?].concat(),
                ));
                k.send(&send(b'p', format!("md5{h}\0").as_bytes())).await?;
            }
            (b'R', Some(10)) => {
                let first = format!("n,,n=,r={nonce}");
                let mut m = b"SCRAM-SHA-256\0".to_vec();
                m.extend((first.len() as u32).to_be_bytes());
                m.extend(first.as_bytes());
                k.send(&send(b'p', &m)).await?;
            }
            (b'R', Some(11)) => {
                let s = String::from_utf8_lossy(&b[4..]).into_owned();
                let m = scram(pw, &nonce, &s).context("bad SCRAM reply")?;
                proof = Some(());
                k.send(&send(b'p', m.as_bytes())).await?;
            }
            (b'R', Some(12)) if proof.is_some() => {}
            (b'E', _) => {
                let s = String::from_utf8_lossy(&b).into_owned();
                // 28P01: wrong password. 28000: this user or address is not allowed.
                return if s.contains("C28P01") || s.contains("C28000") {
                    Ok(false)
                } else {
                    bail!("PostgreSQL error")
                };
            }
            _ => bail!("this PostgreSQL login method is not supported"),
        }
    }
    bail!("unexpected PostgreSQL reply")
}

/// The client's final SCRAM-SHA-256 message (RFC 7677).
fn scram(pw: &str, nonce: &str, server: &str) -> Option<String> {
    let g = |k: &str| server.split(',').find_map(|p| p.strip_prefix(k));
    let (r, salt, n) = (
        g("r=")?,
        B64.decode(g("s=")?).ok()?,
        g("i=")?.parse::<u32>().ok()?,
    );
    // The server chooses the number of rounds, so limit the work it can cause.
    if !r.starts_with(nonce) || n == 0 || n > 200_000 {
        return None;
    }
    let mut key = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        n.try_into().ok()?,
        &salt,
        pw.as_bytes(),
        &mut key,
    );
    let client = crypto::hmac_sha256(&key, b"Client Key");
    let last = format!("c=biws,r={r}");
    let sig = crypto::hmac_sha256(
        &crate::model::sha256(&client),
        format!("n=,r={nonce},{server},{last}").as_bytes(),
    );
    Some(format!(
        "{last},p={}",
        B64.encode(
            client
                .iter()
                .zip(sig)
                .map(|(a, b)| a ^ b)
                .collect::<Vec<_>>()
        )
    ))
}

async fn mqtt(c: &Ctx, user: &str, pw: &str) -> Result<bool> {
    let s = |x: &str| [&(x.len() as u16).to_be_bytes()[..], x.as_bytes()].concat();
    let b = [
        s("MQTT"),
        vec![4, 0xc2, 0, 30],
        s("porthound"),
        s(user),
        s(pw),
    ]
    .concat();
    let mut k = c.conn().await?;
    k.send(&[&[0x10, b.len() as u8][..], &b].concat()).await?;
    let r = k.exact(4).await?;
    match (r[0], r[3]) {
        (0x20, 0) => Ok(true),
        (0x20, 4 | 5) => Ok(false),
        _ => bail!("unexpected MQTT reply"),
    }
}

async fn vnc(c: &Ctx, pw: &str) -> Result<bool> {
    let mut k = c.conn().await?;
    let v = k.exact(12).await?;
    k.send(b"RFB 003.003\n").await?;
    if !v.starts_with(b"RFB") || Rd(&k.exact(4).await?).b32(0) != Some(2) {
        bail!("the VNC server refused the test");
    }
    let ch: [u8; 16] = k.exact(16).await?.try_into().unwrap();
    k.send(&crypto::vnc_response(pw, &ch)).await?;
    match Rd(&k.exact(4).await?).b32(0) {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => bail!("the VNC server blocks more tries"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn scram_example() {
        // RFC 7677, with an empty user name as PostgreSQL uses it, so only the shape is checked.
        let m = super::scram(
            "pencil",
            "abc",
            "r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        )
        .unwrap();
        assert!(m.starts_with("c=biws,r=abcdef,p=") && m.len() == 18 + 44);
        assert!(
            super::scram("pencil", "abc", "r=xyz,s=AAAA,i=4096").is_none(),
            "the server must repeat our nonce"
        );
        assert!(super::scram("pencil", "abc", "r=abcd,s=AAAA,i=999999999").is_none());
    }
}
