//! File services: rsync, and NFS through its RPC services.
use super::Rd;
use crate::{
    engine::Ctx,
    model::{Service, clean, clean_bytes},
    net::Conn,
};
use anyhow::{Context, Result, bail};

pub async fn rsync(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    let v = k.line().await?;
    c.set(
        "rsync.protocol",
        clean(v.trim_start_matches("@RSYNCD:"), 40),
    );
    k.send(b"@RSYNCD: 31.0\n\n").await?;
    let mut mods = vec![];
    for _ in 0..200 {
        match k.line().await {
            Ok(l) if l.starts_with("@RSYNCD: EXIT") => break,
            Ok(l) if l.starts_with('@') => break,
            Ok(l) => {
                if let Some((n, _)) = l.split_once('\t') {
                    mods.push(n.trim().to_string());
                }
            }
            Err(_) => break,
        }
    }
    drop(k);
    let mut open = vec![];
    for m in mods.iter().take(20) {
        let mut k = c.conn().await?;
        k.line().await?;
        k.send(format!("@RSYNCD: 31.0\n{m}\n").as_bytes()).await?;
        // The server may print a message of the day first.
        for _ in 0..50 {
            match k.line().await {
                Ok(l) if l.starts_with("@RSYNCD: OK") => {
                    open.push(clean(m, 100));
                    break;
                }
                Ok(l) if l.starts_with('@') => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
    c.set(
        "rsync.modules",
        mods.iter().map(|m| clean(m, 100)).collect::<Vec<_>>(),
    );
    c.set("rsync.open_modules", open);
    Ok(())
}

fn call(prog: u32, vers: u32, proc_: u32) -> Vec<u8> {
    let mut m = 0x8000_0028u32.to_be_bytes().to_vec();
    for v in [0x5048_0001, 0, 2, prog, vers, proc_, 0, 0, 0, 0] {
        m.extend(v.to_be_bytes());
    }
    m
}

/// Ok(None): the program is not served here.
async fn rpc(c: &mut Conn, prog: u32, vers: u32, proc_: u32) -> Result<Option<Vec<u8>>> {
    c.send(&call(prog, vers, proc_)).await?;
    let mut out = vec![];
    loop {
        let h = Rd(&c.exact(4).await?).b32(0).unwrap();
        out.extend(c.exact((h & 0x7fff_ffff) as usize).await?);
        if h >> 31 == 1 || out.len() > crate::net::MAX_READ {
            break;
        }
    }
    let r = Rd(&out);
    if r.b32(0) != Some(0x5048_0001) || r.b32(4) != Some(1) {
        bail!("not RPC");
    }
    if r.b32(8) != Some(0) {
        return Ok(None);
    }
    let o = 16 + (r.b32(16).context("short RPC")? as usize).next_multiple_of(4) + 4;
    match r.b32(o) {
        Some(0) => Ok(Some(out.get(o + 4..).unwrap_or_default().to_vec())),
        Some(2) => Ok(Some(vec![])), // right program, other version
        _ => Ok(None),
    }
}

pub async fn probe(mut c: Conn) -> Result<Service> {
    for (p, v, n) in [
        (100000, 2, "rpcbind"),
        (100003, 3, "nfs"),
        (100005, 3, "mountd"),
    ] {
        if rpc(&mut c, p, v, 0).await?.is_some() {
            return Ok(Service {
                name: n.into(),
                ..Default::default()
            });
        }
    }
    Ok(Service {
        name: "rpc".into(),
        ..Default::default()
    })
}

fn prog_name(p: u32) -> String {
    match p {
        100000 => "portmapper".into(),
        100003 => "nfs".into(),
        100004 => "ypserv".into(),
        100005 => "mountd".into(),
        100021 => "nlockmgr".into(),
        100024 => "status".into(),
        100227 => "nfs_acl".into(),
        x => x.to_string(),
    }
}

pub async fn rpcbind(c: &Ctx) -> Result<()> {
    let b = rpc(&mut c.conn().await?, 100000, 2, 4)
        .await?
        .context("list refused")?;
    let r = Rd(&b);
    let mut l = std::collections::BTreeSet::new();
    let mut o = 0;
    while r.b32(o) == Some(1) && l.len() < 500 {
        let g = |i| r.b32(o + i).unwrap_or(0);
        l.insert(format!(
            "{} v{} {}/{}",
            prog_name(g(4)),
            g(8),
            if g(12) == 6 { "tcp" } else { "udp" },
            g(16)
        ));
        o += 20;
    }
    c.set("rpcbind.programs", l.into_iter().collect::<Vec<_>>());
    Ok(())
}

pub async fn nfs(c: &Ctx) -> Result<()> {
    let mut v = vec![];
    for n in [2u32, 3, 4] {
        let mut k = c.conn().await?;
        k.send(&call(100003, n, 0)).await?;
        let h = Rd(&k.exact(4).await?).b32(0).unwrap();
        let b = k.exact((h & 0x7fff_ffff) as usize).await?;
        if Rd(&b).b32(20) == Some(0) {
            v.push(n);
        }
    }
    c.set("nfs.versions", v);
    Ok(())
}

/// The export list comes from mountd, which has its own port.
pub async fn mountd(c: &Ctx) -> Result<()> {
    let b = rpc(&mut c.conn().await?, 100005, 3, 5)
        .await?
        .context("export list refused")?;
    let e = exports(&b).context("bad export list")?;
    let world: Vec<_> = e
        .iter()
        .filter(|(_, w)| w.is_empty() || w.iter().any(|x| x == "*" || x == "(everyone)"))
        .map(|(p, _)| p.clone())
        .collect();
    c.set(
        "nfs.exports",
        e.iter()
            .map(|(p, w)| {
                format!(
                    "{p} ({})",
                    if w.is_empty() {
                        "everyone".into()
                    } else {
                        w.join(", ")
                    }
                )
            })
            .collect::<Vec<_>>(),
    );
    c.set("nfs.world_exports", world);
    Ok(())
}

fn exports(b: &[u8]) -> Option<Vec<(String, Vec<String>)>> {
    let r = Rd(b);
    let mut o = 0;
    let text = |o: &mut usize| -> Option<String> {
        let n = r.b32(*o)? as usize;
        let s = clean_bytes(r.at(*o + 4, n)?, 300);
        *o += 4 + n.next_multiple_of(4);
        Some(s)
    };
    let mut out = vec![];
    while r.b32(o)? == 1 && out.len() < 200 {
        o += 4;
        let p = text(&mut o)?;
        let mut g = vec![];
        while r.b32(o)? == 1 && g.len() < 200 {
            o += 4;
            g.push(text(&mut o)?);
        }
        o += 4;
        out.push((p, g));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn export_list() {
        let b = b"\0\0\0\x01\0\0\0\x04/srv\0\0\0\x01\0\0\0\x01*\0\0\0\0\0\0\0\0\0\0\0";
        assert_eq!(
            super::exports(b).unwrap(),
            vec![("/srv".to_string(), vec!["*".to_string()])]
        );
        for n in 0..b.len() {
            let _ = super::exports(&b[..n]);
        }
    }
}
