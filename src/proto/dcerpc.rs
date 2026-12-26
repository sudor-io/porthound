//! MSRPC: the endpoint mapper, and the call format shared with SMB pipes.
use super::{Rd, from_utf16};
use crate::{
    engine::Ctx,
    model::{Service, clean, clean_bytes},
    net::Conn,
};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;

pub const EPM: ([u8; 16], u16) = (
    [
        0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0,
        0xfa,
    ],
    3,
);
pub const SRVSVC: ([u8; 16], u16) = (
    [
        0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1,
        0x88,
    ],
    3,
);
/// RPC services worth naming in a report.
const NAMES: &[(&str, &str)] = &[
    (
        "e3514235-4b06-11d1-ab04-00c04fc2dcd2",
        "Directory replication",
    ),
    ("12345678-1234-abcd-ef00-01234567cffb", "Netlogon"),
    (
        "12345778-1234-abcd-ef00-0123456789ab",
        "Local security policy",
    ),
    ("12345778-1234-abcd-ef00-0123456789ac", "Account database"),
    (SPOOLER, "Print spooler"),
    (CERTIFICATES, "Certificate services"),
    (DEPLOYMENT, "Windows Deployment Services"),
    (
        "c681d488-d850-11d0-8c52-00c04fd90f7e",
        "Encrypting file system",
    ),
    (
        "df1941c5-fe89-4e79-bf10-463657acf44d",
        "Encrypting file system",
    ),
    ("50abc2a4-574d-40b3-9d66-ee4fd5fba076", "DNS management"),
    ("367abb81-9844-35f1-ad32-98f038001003", "Service control"),
    ("86d35949-83c9-4044-b424-db363231fd0c", "Task scheduler"),
    ("f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "Event log"),
    (
        "6b5bdd1e-528c-422c-af8c-a4079be4fe48",
        "Firewall management",
    ),
    ("d95afe70-a6d5-4259-822e-2c84da1ddb0d", "Remote shutdown"),
    (
        "897e2e5f-93f3-4376-9c9c-fd2277495c27",
        "File replication (DFSR)",
    ),
    (
        "4fc742e0-4a10-11cf-8273-00aa004ae673",
        "Distributed file system",
    ),
    ("6bffd098-a112-3610-9833-46c3f874532d", "DHCP management"),
];
const SPOOLER: &str = "12345678-1234-abcd-ef00-0123456789ab";
const CERTIFICATES: &str = "91ae6020-9e3c-11cf-8d7c-00aa00c091be";
const DEPLOYMENT: &str = "1a927394-352e-4553-ae3f-7cf4aafca620";
const SHOWN: [(&str, &str); 3] = [
    (SPOOLER, "msrpc.print_spooler"),
    (CERTIFICATES, "msrpc.certificate_services"),
    (DEPLOYMENT, "msrpc.deployment_services"),
];
/// Endpoints to ask for in one call. Windows refuses more.
const BATCH: u32 = 500;

const NDR: [u8; 20] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
    2, 0, 0, 0,
];

fn pdu(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    m.extend((16 + body.len() as u16).to_le_bytes());
    m.extend([0, 0, 1, 0, 0, 0]);
    m.extend(body);
    m
}

pub fn bind(i: ([u8; 16], u16)) -> Vec<u8> {
    let mut b = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
    b.extend(i.0);
    b.extend(i.1.to_le_bytes());
    b.extend([0, 0]);
    b.extend(NDR);
    pdu(11, &b)
}

pub fn request(op: u16, stub: &[u8]) -> Vec<u8> {
    let mut b = (stub.len() as u32).to_le_bytes().to_vec();
    b.extend([0, 0]);
    b.extend(op.to_le_bytes());
    b.extend(stub);
    pdu(0, &b)
}

/// Is this a bind reply? Used to recognise the service.
pub fn is_bind_reply(b: &[u8]) -> bool {
    b.len() >= 16 && b[0] == 5 && b[1] == 0 && matches!(b[2], 12 | 13)
}

async fn read_pdu(c: &mut Conn) -> Result<Vec<u8>> {
    let mut h = c.exact(16).await?;
    let n = Rd(&h).u16(8).unwrap() as usize;
    if h[0] != 5 || n < 16 {
        bail!("not MSRPC");
    }
    h.extend(c.exact(n - 16).await?);
    Ok(h)
}

pub async fn probe(mut c: Conn) -> Result<Service> {
    c.send(&bind(EPM)).await?;
    if !is_bind_reply(&read_pdu(&mut c).await?) {
        bail!("not MSRPC");
    }
    Ok(Service {
        name: "msrpc".into(),
        ..Default::default()
    })
}

pub async fn run(c: &Ctx) -> Result<()> {
    let mut s = c.conn().await?;
    s.send(&bind(EPM)).await?;
    if read_pdu(&mut s).await?[2] != 12 {
        // Another RPC service. The list of all services is not here.
        c.set("msrpc.endpoint_mapper", false);
        SHOWN.iter().for_each(|(_, fact)| c.set(fact, false));
        return Ok(());
    }
    let mut e = BTreeSet::new();
    let mut handle = vec![0u8; 20];
    let mut whole = false;
    for turn in 0..10 {
        let mut stub = vec![0u8; 12];
        stub.extend(1u32.to_le_bytes());
        stub.extend(&handle);
        stub.extend(BATCH.to_le_bytes());
        s.send(&request(2, &stub)).await?;
        let mut out = vec![];
        loop {
            let p = read_pdu(&mut s).await?;
            if p[2] != 2 {
                if turn == 0 {
                    c.set("msrpc.endpoint_mapper", false);
                    // "Unknown interface": another RPC service, as above. Any other error
                    // may hide a list, so the services stay unknown.
                    if Rd(&p).u32(24) == Some(0x1c01_0003) {
                        SHOWN.iter().for_each(|(_, fact)| c.set(fact, false));
                    }
                    return Ok(());
                }
                bail!("the endpoint list stopped early");
            }
            out.extend(p.get(24..).unwrap_or_default());
            if p[3] & 2 != 0 || out.len() > crate::net::MAX_READ {
                break;
            }
        }
        // The last reply says that nothing is left, and may have no entries.
        let n = Rd(&out).u32(20).context("short endpoint list")?;
        handle = out[..20].to_vec();
        if n > 0 {
            e.extend(endpoints(&out).context("could not read the endpoint list")?);
        }
        if n < BATCH || handle.iter().all(|b| *b == 0) {
            whole = true;
            break;
        }
    }
    c.set("msrpc.endpoint_mapper", true);
    c.set("msrpc.endpoint_count", e.len());
    // Those that the network can reach come first, so the limit never hides them.
    let (local, net): (Vec<_>, Vec<_>) = e.into_iter().partition(|x| x.contains(" local "));
    c.set("msrpc.services", services(&net));
    c.set("msrpc.tcp_ports", tcp_ports(&net));
    for (id, fact) in SHOWN {
        let found = net.iter().any(|x| x.starts_with(id));
        // A list that is cut off cannot prove that a service is missing.
        if found || whole {
            c.set(fact, found);
        }
        if found {
            let own: Vec<_> = net.iter().filter(|x| x.starts_with(id)).cloned().collect();
            c.set(&format!("{fact}_at"), services(&own));
        }
    }
    c.set(
        "msrpc.endpoints",
        net.into_iter().chain(local).take(200).collect::<Vec<_>>(),
    );
    Ok(())
}

/// Every TCP port in the list, including those of services we have no name for.
fn tcp_ports(net: &[String]) -> BTreeSet<u16> {
    net.iter()
        .flat_map(|x| x.split(" (").next().unwrap_or_default().split_whitespace())
        .filter_map(|w| w.strip_prefix("tcp/").or(w.strip_prefix("http/")))
        .filter_map(|p| p.parse().ok())
        .filter(|p| *p != 0)
        .collect()
}

/// Known services with the ports they use, such as "Print spooler (tcp/52759)".
fn services(net: &[String]) -> Vec<String> {
    let mut found: std::collections::BTreeMap<&str, BTreeSet<String>> = Default::default();
    for x in net {
        let Some((_, name)) = NAMES.iter().find(|(id, _)| x.starts_with(id)) else {
            continue;
        };
        let at = found.entry(name).or_default();
        at.extend(
            x.split_whitespace()
                .filter(|w| {
                    ["tcp/", "udp/", "http/"].iter().any(|p| w.starts_with(p))
                        && w.ends_with(|c: char| c.is_ascii_digit())
                })
                .map(String::from),
        );
    }
    found
        .into_iter()
        .map(|(n, at)| {
            if at.is_empty() {
                format!("{n} (pipe)")
            } else {
                format!("{n} ({})", at.into_iter().collect::<Vec<_>>().join(", "))
            }
        })
        .collect()
}

fn uuid(b: &[u8]) -> String {
    let r = Rd(b);
    format!(
        "{:08x}-{:04x}-{:04x}-{}-{}",
        r.u32(0).unwrap_or(0),
        r.u16(4).unwrap_or(0),
        r.u16(6).unwrap_or(0),
        crate::model::hex(&b[8..10]),
        crate::model::hex(&b[10..16])
    )
}

fn endpoints(b: &[u8]) -> Option<BTreeSet<String>> {
    let r = Rd(b);
    let n = r.u32(20)? as usize;
    let mut o = 24 + 12;
    let mut notes = vec![];
    for _ in 0..n.min(2000) {
        let ptr = r.u32(o + 16)?;
        let len = r.u32(o + 24)? as usize;
        let note = clean_bytes(r.at(o + 28, len)?.split(|&x| x == 0).next()?, 80);
        if ptr != 0 {
            notes.push(note);
        }
        o = (o + 28 + len).next_multiple_of(4);
    }
    let mut out = BTreeSet::new();
    for note in notes {
        let len = r.u32(o + 4)? as usize;
        if let Some(t) = tower(r.at(o + 8, len)?) {
            out.insert(if note.is_empty() {
                t
            } else {
                format!("{t} ({note})")
            });
        }
        o = (o + 8 + len).next_multiple_of(4);
    }
    Some(out)
}

fn tower(b: &[u8]) -> Option<String> {
    let r = Rd(b);
    let mut o = 2;
    let (mut id, mut place) = (None, vec![]);
    for f in 0..r.u16(0)?.min(10) {
        let ll = r.u16(o)? as usize;
        let l = r.at(o + 2, ll)?;
        let rl = r.u16(o + 2 + ll)? as usize;
        let v = r.at(o + 4 + ll, rl)?;
        o += 4 + ll + rl;
        if f == 0 && ll >= 19 {
            id = Some(format!("{} v{}", uuid(&l[1..17]), Rd(l).u16(17)?));
        } else if f >= 3 {
            match (l.first()?, rl) {
                (7, 2) => place.push(format!("tcp/{}", Rd(v).b16(0)?)),
                (8, 2) => place.push(format!("udp/{}", Rd(v).b16(0)?)),
                (0x1f, 2) => place.push(format!("http/{}", Rd(v).b16(0)?)),
                (0x0f, _) => place.push(format!("pipe {}", clean_bytes(v, 80))),
                (0x10, _) => place.push(format!("local {}", clean_bytes(v, 80))),
                _ => {}
            }
        }
    }
    Some(format!("{} {}", id?, place.join(" ")).trim().to_string())
}

/// NetShareEnumAll, level 1.
pub fn share_request() -> Vec<u8> {
    let mut s = vec![];
    for v in [0u32, 1, 1, 0x20004, 0, 0, 0xffff_ffff, 0] {
        s.extend(v.to_le_bytes());
    }
    s
}

pub fn shares(stub: &[u8]) -> Option<Vec<String>> {
    let r = Rd(stub);
    let n = r.u32(12)? as usize;
    if n == 0 {
        return Some(vec![]);
    }
    let mut o = 24 + n.checked_mul(12)?;
    let mut out = vec![];
    for _ in 0..n.min(200) {
        let mut s = [String::new(), String::new()];
        for x in &mut s {
            let len = r.u32(o + 8)? as usize;
            *x = clean(
                from_utf16(r.at(o + 12, len.checked_mul(2)?)?).trim_end_matches('\0'),
                100,
            );
            o = (o + 12 + len * 2).next_multiple_of(4);
        }
        out.push(s[0].clone());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_services() {
        let l = [
            "12345678-1234-abcd-ef00-0123456789ab v1 tcp/52759",
            "e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4 pipe \\pipe\\lsass (x tcp/note)",
            "e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4 tcp/49664 (x)",
            "e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4 http/52758",
            "91ae6020-9e3c-11cf-8d7c-00aa00c091be v0 pipe \\pipe\\cert",
            "00000000-0000-0000-0000-000000000000 v1 tcp/1",
        ]
        .map(String::from);
        assert_eq!(
            super::tcp_ports(&l).into_iter().collect::<Vec<_>>(),
            [1, 49664, 52758, 52759]
        );
        assert_eq!(
            super::services(&l),
            [
                "Certificate services (pipe)",
                "Directory replication (http/52758, tcp/49664)",
                "Print spooler (tcp/52759)"
            ]
        );
    }
}
