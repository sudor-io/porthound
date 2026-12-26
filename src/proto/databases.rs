//! Databases and data stores. Access is proven with metadata only, never stored data.
use super::Rd;
use crate::{
    engine::Ctx,
    model::{Service, clean, clean_bytes},
    net::Conn,
};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

fn svc(name: &str, product: &str, version: Option<String>, cpe: &str) -> Service {
    Service {
        name: name.into(),
        product: Some(product.into()),
        version: version.filter(|v| !v.is_empty()),
        cpe: Some(cpe.into()),
        ..Default::default()
    }
}

// ---- Redis ----

/// One command, one reply (simple strings, errors, integers and bulk strings).
pub async fn redis_command(c: &mut Conn, args: &[&str]) -> Result<(bool, String)> {
    let mut m = format!("*{}\r\n", args.len());
    for a in args {
        m += &format!("${}\r\n{a}\r\n", a.len());
    }
    c.send(m.as_bytes()).await?;
    let l = c.line().await?;
    match l.as_bytes().first() {
        Some(b'+' | b':') => Ok((true, clean(&l[1..], 1000))),
        Some(b'-') => Ok((false, clean(&l[1..], 1000))),
        Some(b'$') => {
            let n: i64 = l[1..].parse().context("not Redis")?;
            let b = if n > 0 {
                c.exact(n as usize).await?
            } else {
                vec![]
            };
            Ok((true, String::from_utf8_lossy(&b).to_string()))
        }
        Some(b'*') => Ok((true, l)),
        _ => bail!("not Redis"),
    }
}

pub async fn redis_probe(mut c: Conn) -> Result<Service> {
    let (ok, r) = redis_command(&mut c, &["PING"]).await?;
    if (ok && r == "PONG")
        || (!ok
            && ["NOAUTH", "DENIED", "NOPERM", "ERR", "LOADING", "MASTERDOWN"]
                .iter()
                .any(|p| r.starts_with(p)))
    {
        return Ok(svc("redis", "Redis", None, "redis:redis"));
    }
    bail!("not Redis")
}

pub async fn redis(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    let (ok, r) = redis_command(&mut k, &["INFO", "server"]).await?;
    if !ok {
        let denied = ["NOAUTH", "DENIED", "NOPERM"]
            .iter()
            .any(|p| r.starts_with(p));
        if denied {
            c.set("redis.no_auth", false);
            return Ok(());
        }
        bail!("Redis answered with an error: {r}");
    }
    c.set("redis.no_auth", true);
    let get = |k: &str| {
        r.lines()
            .find_map(|l| l.trim().strip_prefix(k)?.strip_prefix(':'))
            .map(|v| clean(v, 100))
    };
    c.opt("redis.os", get("os"));
    c.opt("redis.mode", get("redis_mode"));
    let valkey = get("valkey_version");
    c.update(|s| {
        if let Some(v) = valkey {
            *s = Service {
                tls: s.tls,
                identified: s.identified,
                ..svc("redis", "Valkey", Some(v), "lfprojects:valkey")
            };
        } else {
            s.version = get("redis_version");
        }
    });
    Ok(())
}

// ---- Memcached ----

pub async fn memcached_probe(mut c: Conn) -> Result<Service> {
    c.send(b"version\r\n").await?;
    let l = c.line().await?;
    let v = l.strip_prefix("VERSION ").context("not Memcached")?;
    Ok(svc(
        "memcached",
        "Memcached",
        Some(clean(v, 40)),
        "memcached:memcached",
    ))
}

pub async fn memcached(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    k.send(b"stats\r\n").await?;
    let l = k.line().await?;
    c.set("memcached.no_auth", l.starts_with("STAT "));
    Ok(())
}

pub fn memcached_udp_query() -> Vec<u8> {
    b"\0\x01\0\0\0\x01\0\0version\r\n".to_vec()
}

// ---- MySQL ----

pub fn mysql_greeting(b: &[u8]) -> Option<Service> {
    let p = b.get(4..)?;
    let len = b[0] as usize | (b[1] as usize) << 8 | (b[2] as usize) << 16;
    if p.is_empty() || b[3] != 0 || !(4..=4096).contains(&len) {
        return None;
    }
    if p[0] == 0xff {
        // "Host is not allowed to connect" and similar
        let t = clean_bytes(p.get(3..)?, 200);
        return (t.contains("MySQL") || t.contains("MariaDB") || t.starts_with("Host ")).then(
            || Service {
                name: "mysql".into(),
                banner: Some(t),
                ..Default::default()
            },
        );
    }
    if p[0] != 10 {
        return None;
    }
    let end = p.iter().position(|&x| x == 0)?;
    let v = clean_bytes(&p[1..end], 80);
    let maria = v.contains("MariaDB");
    let ver = v
        .trim_start_matches("5.5.5-")
        .split('-')
        .next()
        .unwrap_or("")
        .to_string();
    let mut s = if maria {
        svc("mysql", "MariaDB", Some(ver), "mariadb:mariadb")
    } else {
        svc("mysql", "MySQL", Some(ver), "oracle:mysql")
    };
    s.banner = Some(v);
    Some(s)
}

pub async fn mysql(c: &Ctx) -> Result<()> {
    let mut k = c.raw().await?;
    let h = k.exact(4).await?;
    let p = k.exact(h[0] as usize | (h[1] as usize) << 8).await?;
    if p.first() == Some(&0xff) {
        c.set("mysql.host_blocked", true);
        return Ok(());
    }
    let end = p.iter().position(|&x| x == 0).context("bad greeting")?;
    let caps = Rd(&p).u16(end + 1 + 4 + 8 + 1).context("short greeting")?;
    c.set("mysql.host_blocked", false);
    c.set("mysql.tls", caps & 0x0800 != 0);
    let tail = p.strip_suffix(&[0]).unwrap_or(&p);
    if let Some(i) = tail.iter().rposition(|&x| x == 0) {
        c.set("mysql.auth_plugin", clean_bytes(&tail[i + 1..], 60));
    }
    Ok(())
}

// ---- PostgreSQL ----

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

pub async fn postgres_starttls(c: &mut Conn) -> Result<()> {
    c.send(&SSL_REQUEST).await?;
    match c.exact(1).await?[0] {
        b'S' => Ok(()),
        _ => bail!("no TLS"),
    }
}

pub fn startup() -> Vec<u8> {
    let b = b"\0\x03\0\0user\0postgres\0database\0postgres\0\0";
    [&(b.len() as u32 + 4).to_be_bytes()[..], b].concat()
}

pub async fn postgres_probe(mut c: Conn) -> Result<Service> {
    c.send(&SSL_REQUEST).await?;
    let r = c.exact(1).await?[0];
    if r != b'S' && r != b'N' {
        bail!("not PostgreSQL");
    }
    if r == b'N' {
        // A single 'N' could be anything, so confirm.
        c.send(&startup()).await?;
        if !matches!(c.exact(1).await?[0], b'R' | b'E') {
            bail!("not PostgreSQL");
        }
    }
    Ok(svc(
        "postgresql",
        "PostgreSQL",
        None,
        "postgresql:postgresql",
    ))
}

pub async fn postgres(c: &Ctx) -> Result<()> {
    let mut k = c.raw().await?;
    let tls = postgres_starttls(&mut k).await.is_ok();
    drop(k);
    c.set("postgresql.tls", tls);
    let mut plain = c.raw().await?;
    plain.send(&startup()).await?;
    let mut msg = pg_message(&mut plain).await?;
    // Access may be allowed only over TLS.
    if tls && msg.0 == b'E' && String::from_utf8_lossy(&msg.1).contains("no encryption") {
        c.set("postgresql.tls_required", true);
        drop(plain);
        let mut k = c.raw().await?;
        postgres_starttls(&mut k).await?;
        k = k.tls(&c.t.host).await?;
        k.send(&startup()).await?;
        msg = pg_message(&mut k).await?;
        plain = k;
    }
    match (msg.0, Rd(&msg.1).b32(0)) {
        (b'R', Some(0)) => {
            c.set("postgresql.no_password", true);
            for _ in 0..40 {
                let Ok((t, b)) = pg_message(&mut plain).await else {
                    break;
                };
                if t == b'S' && b.starts_with(b"server_version\0") {
                    let v = clean_bytes(&b[15..], 80);
                    c.update(|s| s.version = v.split_whitespace().next().map(String::from));
                }
                if t == b'Z' {
                    break;
                }
            }
        }
        (b'R', Some(m)) => {
            c.set("postgresql.no_password", false);
            c.set(
                "postgresql.auth_method",
                match m {
                    3 => "cleartext",
                    5 => "md5",
                    7 | 8 => "gss",
                    9 => "sspi",
                    10 => "scram",
                    _ => "other",
                },
            );
        }
        (b'E', _) => c.set("postgresql.no_password", false),
        _ => bail!("unexpected PostgreSQL reply"),
    }
    Ok(())
}

pub async fn pg_message(c: &mut Conn) -> Result<(u8, Vec<u8>)> {
    let h = c.exact(5).await?;
    let n = Rd(&h).b32(1).unwrap() as usize;
    if n < 4 {
        bail!("bad PostgreSQL message");
    }
    Ok((h[0], c.exact(n - 4).await?))
}

// ---- Microsoft SQL Server ----

fn prelogin() -> Vec<u8> {
    let mut b = vec![0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff];
    b.extend([0; 6]);
    b.push(0);
    let mut m = vec![0x12, 1];
    m.extend((b.len() as u16 + 8).to_be_bytes());
    m.extend([0, 0, 0, 0]);
    m.extend(b);
    m
}

async fn mssql_ask(c: &mut Conn) -> Result<(String, u8)> {
    c.send(&prelogin()).await?;
    let h = c.exact(8).await?;
    let n = Rd(&h).b16(2).unwrap() as usize;
    if h[0] != 4 || n < 8 {
        bail!("not SQL Server");
    }
    let b = c.exact(n - 8).await?;
    let r = Rd(&b);
    let (mut ver, mut enc) = (None, None);
    for i in 0..10 {
        let t = r.u8(i * 5).context("bad reply")?;
        if t == 0xff {
            break;
        }
        let o = r.b16(i * 5 + 1).context("bad reply")? as usize;
        match t {
            0 => {
                ver = r
                    .at(o, 4)
                    .map(|v| format!("{}.{}.{}", v[0], v[1], u16::from_be_bytes([v[2], v[3]])))
            }
            1 => enc = r.u8(o),
            _ => {}
        }
    }
    Ok((ver.context("not SQL Server")?, enc.unwrap_or(2)))
}

pub async fn mssql_probe(mut c: Conn) -> Result<Service> {
    let (v, _) = mssql_ask(&mut c).await?;
    let cpe = mssql_cpe(&v);
    Ok(svc("mssql", "Microsoft SQL Server", Some(v), cpe))
}

/// NVD lists each release as its own product. Older ones are not in the database, so the
/// report says their flaws are not known.
fn mssql_cpe(v: &str) -> &'static str {
    match v.split('.').next() {
        Some("13") => "microsoft:sql_server_2016",
        Some("14") => "microsoft:sql_server_2017",
        Some("15") => "microsoft:sql_server_2019",
        Some("16") => "microsoft:sql_server_2022",
        Some("17") => "microsoft:sql_server_2025",
        _ => "microsoft:sql_server",
    }
}

pub async fn mssql(c: &Ctx) -> Result<()> {
    let (v, enc) = mssql_ask(&mut c.raw().await?).await?;
    c.set(
        "mssql.encryption",
        match enc {
            0 => "off",
            1 => "on",
            2 => "not supported",
            3 => "required",
            _ => "unknown",
        },
    );
    c.set("mssql.encryption_required", matches!(enc, 1 | 3));
    let major: u32 = v
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    // Extended support ended for SQL Server 2014 (12.x) on 2024-07-09 and 2016 (13.x) on 2026-07-14.
    c.set("mssql.unsupported", major > 0 && major < 14);
    Ok(())
}

/// SQL Server Browser on UDP 1434.
pub fn mssql_browser(b: &[u8]) -> Option<Vec<String>> {
    if b.first() != Some(&5) {
        return None;
    }
    let t = clean_bytes(b.get(3..)?, 4000);
    Some(
        t.split(";;")
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.replace(';', " "))
            .take(50)
            .collect(),
    )
}

// ---- Oracle ----

pub async fn oracle_probe(mut c: Conn) -> Result<Service> {
    let d = b"(DESCRIPTION=(CONNECT_DATA=(COMMAND=version)))";
    let mut m = (58 + d.len() as u16).to_be_bytes().to_vec();
    m.extend([
        0, 0, 1, 0, 0, 0, 1, 0x36, 1, 0x2c, 0, 0, 8, 0, 0x7f, 0xff, 0x7f, 8, 0, 0, 0, 1,
    ]);
    m.extend((d.len() as u16).to_be_bytes());
    m.extend([0, 58, 0, 0, 0, 0]);
    m.resize(58, 0);
    m.extend(d);
    let r = c.ask(&m).await?;
    let t = String::from_utf8_lossy(&r).to_string();
    if r.len() < 8
        || !matches!(r[4], 2 | 4 | 5 | 6 | 11)
        || !(t.contains("(DESCRIPTION=") || t.contains("TNSLSNR") || r[4] == 11)
    {
        bail!("not Oracle");
    }
    let mut v = t.split("Version ").nth(1).map(|v| {
        v.chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect::<String>()
    });
    if v.is_none() {
        if let Some(n) = t
            .split("VSNNUM=")
            .nth(1)
            .and_then(|n| n.split(')').next()?.parse::<u32>().ok())
            .filter(|n| *n > 0)
        {
            v = Some(format!(
                "{}.{}.{}.{}.{}",
                n >> 24,
                n >> 20 & 15,
                n >> 12 & 255,
                n >> 8 & 15,
                n & 255
            ));
        }
    }
    Ok(svc(
        "oracle",
        "Oracle TNS listener",
        v,
        "oracle:database_server",
    ))
}

// ---- MongoDB ----

enum B<'a> {
    I(i32),
    S(&'a str),
    T(bool),
}

fn bson(f: &[(&str, B)]) -> Vec<u8> {
    let mut b = vec![];
    for (k, v) in f {
        b.push(match v {
            B::I(_) => 0x10,
            B::S(_) => 2,
            B::T(_) => 8,
        });
        b.extend(k.as_bytes());
        b.push(0);
        match v {
            B::I(i) => b.extend(i.to_le_bytes()),
            B::T(t) => b.push(*t as u8),
            B::S(s) => {
                b.extend((s.len() as u32 + 1).to_le_bytes());
                b.extend(s.as_bytes());
                b.push(0);
            }
        }
    }
    let mut o = (b.len() as u32 + 5).to_le_bytes().to_vec();
    o.extend(b);
    o.push(0);
    o
}

pub fn unbson(b: &[u8], depth: u8) -> Option<Value> {
    let r = Rd(b);
    let end = r.u32(0)? as usize;
    if end > b.len() || depth > 12 {
        return None;
    }
    let mut m = Map::new();
    let mut o = 4;
    while o < end {
        let t = r.u8(o)?;
        if t == 0 {
            break;
        }
        let n = b.get(o + 1..end)?.iter().position(|&x| x == 0)?;
        let k = clean_bytes(&b[o + 1..o + 1 + n], 100);
        o += n + 2;
        let (v, len) = match t {
            1 => (json!(f64::from_bits(r.u64(o)?)), 8),
            2 | 13 | 14 => {
                let n = r.u32(o)? as usize;
                (
                    json!(clean_bytes(r.at(o + 4, n)?.strip_suffix(&[0])?, 300)),
                    4 + n,
                )
            }
            3 | 4 => {
                let n = r.u32(o)? as usize;
                let v = unbson(r.at(o, n)?, depth + 1)?;
                (
                    if t == 4 {
                        Value::Array(v.as_object()?.values().cloned().collect())
                    } else {
                        v
                    },
                    n.max(5),
                )
            }
            5 => (Value::Null, 5 + r.u32(o)? as usize),
            7 => (Value::Null, 12),
            8 => (json!(r.u8(o)? != 0), 1),
            9 | 17 | 18 => (json!(r.u64(o)? as i64), 8),
            10 | 6 => (Value::Null, 0),
            16 => (json!(r.u32(o)? as i32), 4),
            19 => (Value::Null, 16),
            _ => return None,
        };
        m.insert(k, v);
        o = o.checked_add(len)?;
    }
    Some(Value::Object(m))
}

async fn mongo_ask(c: &mut Conn, cmd: &[(&str, B<'_>)]) -> Result<Value> {
    let d = bson(cmd);
    let mut m = (21 + d.len() as u32).to_le_bytes().to_vec();
    m.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    m.extend(2013u32.to_le_bytes());
    m.extend([0; 5]);
    m.extend(d);
    c.send(&m).await?;
    let h = c.exact(16).await?;
    let (n, op) = (Rd(&h).u32(0).unwrap() as usize, Rd(&h).u32(12).unwrap());
    if op != 2013 || n < 26 {
        bail!("not MongoDB");
    }
    let b = c.exact(n - 16).await?;
    unbson(&b[5..], 0).context("bad MongoDB reply")
}

pub async fn mongodb_probe(mut c: Conn) -> Result<Service> {
    let r = mongo_ask(&mut c, &[("hello", B::I(1)), ("$db", B::S("admin"))]).await?;
    if r.get("ok").is_none() {
        bail!("not MongoDB");
    }
    Ok(svc("mongodb", "MongoDB", None, "mongodb:mongodb"))
}

pub async fn mongodb(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    let h = mongo_ask(&mut k, &[("hello", B::I(1)), ("$db", B::S("admin"))]).await?;
    c.opt(
        "mongodb.replica_set",
        h["setName"].as_str().map(String::from),
    );
    let v = mongo_ask(&mut k, &[("buildInfo", B::I(1)), ("$db", B::S("admin"))]).await?;
    if let Some(v) = v["version"].as_str() {
        c.update(|s| s.version = Some(v.into()));
    }
    let l = mongo_ask(
        &mut k,
        &[
            ("listDatabases", B::I(1)),
            ("nameOnly", B::T(true)),
            ("$db", B::S("admin")),
        ],
    )
    .await?;
    let ok = l["ok"].as_f64().or(l["ok"].as_i64().map(|x| x as f64)) == Some(1.0);
    c.set("mongodb.no_auth", ok);
    if let Some(a) = l["databases"].as_array() {
        c.set("mongodb.database_count", a.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bson_round_trip() {
        let b = bson(&[("a", B::I(5)), ("b", B::S("hi")), ("c", B::T(true))]);
        assert_eq!(unbson(&b, 0).unwrap(), json!({"a":5,"b":"hi","c":true}));
        for n in 0..b.len() {
            let _ = unbson(&b[..n], 0);
        }
        // A nested document that claims to be zero bytes long must not loop.
        let _ = unbson(b"\x0d\0\0\0\x03a\0\0\0\0\0\0\0", 0);
    }
    #[test]
    fn mysql() {
        let mut p = b"\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\0".to_vec();
        p.extend([0; 40]);
        let mut b = vec![p.len() as u8, 0, 0, 0];
        b.extend(p);
        let s = mysql_greeting(&b).unwrap();
        assert_eq!(
            (s.product.as_deref(), s.version.as_deref()),
            (Some("MariaDB"), Some("10.11.6"))
        );
        assert!(mysql_greeting(b"220 ftp ready\r\n").is_none());
        assert!(mysql_greeting(b"\x04\0\0\0").is_none());
    }
}
