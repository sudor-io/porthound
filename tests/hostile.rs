//! A scanner reads replies from unknown machines. Broken or hostile ones must never
//! crash it, hang it, or make it use a lot of memory.
use porthound::{engine, model::*, net::Net, template};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SEEDS: &[&[u8]] = &[
    b"SSH-2.0-OpenSSH_9.6p1\r\n\0\0\0\x20\x05\x14aaaaaaaaaaaaaaaa\0\0\0\x05a,b,c\0\0\0\xff",
    b"220 mail ESMTP Exim 4.98\r\n250-x\r\n250-STARTTLS\r\n250 AUTH NTLM LOGIN\r\n334 TlRMTVNTUAACAAAA\r\n",
    b"220 (vsFTPd 3.0.5)\r\n211-F\r\n211 End\r\n234 ok\r\n331 x\r\n230 in\r\n",
    b"\x4a\0\0\0\x0a8.0.1\0\x01\0\0\0abcdefgh\0\xff\xf7\x21\x02\0\xff\x81\x15\0\0\0\0\0\0\0\0\0\0abcdefghijkl\0mysql_native_password\0",
    b"RFB 003.008\n\x02\x01\x13\0\x02\0\x09\0\0\x01\x02",
    b"@RSYNCD: 31.0\n data \t x\n@RSYNCD: EXIT\n",
    b"HTTP/1.1 200 OK\r\nServer: Docker/20.1\r\nApi-Version: 1\r\nTransfer-Encoding: chunked\r\n\r\nff\r\n{\"a\":[[[[",
    b"\0\0\0\xa0\xfeSMB\x40\0\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x41\0\x01\0\x02\x02\0\0NTLMSSP\0\x02\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    b"\x30\x84\0\0\0\x40\x02\x01\x01\x64\x84\0\0\0\x30\x04\0\x30\x2c\x30\x2a\x04\x0enamingContexts\x31\x18\x04\x16dc=a,dc=b,dc=c,dc=dddd",
    b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0\x02\x1f\x08\0\x02\0\0\0",
    b"\x05\0\x0c\x03\x10\0\0\0\x18\0\0\0\x01\0\0\0aaaaaaaa\x05\0\x02\x03\x10\0\0\0\x40\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff",
    b"+PONG\r\n$999999999\r\nredis_version:7\r\n",
    b"\x80\0\0\x1c\x50\x48\0\x01\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01",
    b"\x25\0\0\0\x01\0\0\0\0\0\0\0\xdd\x07\0\0\0\0\0\0\0\x10\0\0\0\x01ok\0\0\0\0\0\0\0\xf0\x3f\0",
    b"\x04\x01\0\x25\0\0\0\0\0\0\x0b\0\x06\x01\0\x11\0\x01\xff\x10\0\x10\x04\0\0\x01",
    b"R\0\0\0\x08\0\0\0\0S\0\0\0\x19server_version\0 17\0\0Z\0\0\0\x05I",
    b"\x16\x03\x03\0\x30\x02\0\0\x2c\x03\x03aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\xff\xc0\x2f\0",
    b"\x20\x02\0\0", b"\x01\0\x0b\0\0\0\xff\xff", b"VERSION 1.6\r\nSTAT a\r\n", b"", b"\xff\xff\xff\xff\xff\xff\xff\xff",
];

fn next(r: &mut u64) -> usize {
    *r = r
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*r >> 33) as usize
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn survives_broken_servers() {
    // The usual ports matter to identification, so bind high ones and use many of them.
    let mut targets = vec![];
    for n in 0..240usize {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        targets.push(Target {
            host: "localhost".into(),
            ip: "127.0.0.1".parse().unwrap(),
            port: l.local_addr().unwrap().port(),
            proto: Proto::Tcp,
        });
        tokio::spawn(async move {
            let mut r = 0x9e37_79b9_u64.wrapping_mul(n as u64 + 1);
            while let Ok((mut s, _)) = l.accept().await {
                let mut d = SEEDS[n % SEEDS.len()].to_vec();
                // The first round is unchanged; later ones are damaged in several ways.
                if n >= SEEDS.len() && !d.is_empty() {
                    for _ in 0..1 + next(&mut r) % 4 {
                        let i = next(&mut r) % d.len();
                        match next(&mut r) % 4 {
                            0 => d[i] = next(&mut r) as u8,
                            1 => d[i] = 0xff,
                            2 => d.truncate(i.max(1)),
                            _ => {
                                let c = d[i..].to_vec();
                                d.extend(c);
                            }
                        }
                    }
                }
                tokio::spawn(async move {
                    let _ = s.write_all(&d).await;
                    let mut b = [0u8; 4096];
                    for _ in 0..20 {
                        match tokio::time::timeout(Duration::from_millis(300), s.read(&mut b)).await
                        {
                            Ok(Ok(n)) if n > 0 => {
                                if s.write_all(&d).await.is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                });
            }
        });
    }
    let n = targets.len();
    let net = Arc::new(Net::new(&targets, Duration::from_millis(400), 256, 128));
    let o = Arc::new(engine::Opts {
        intrusive: true,
        external: true,
        zones: vec!["a.b".into()],
        host_time: Duration::from_secs(100),
        hosts_at_once: 4,
        ports_at_once: 48,
        ..Default::default()
    });
    let r = engine::scan(
        targets,
        net,
        o,
        template::builtin().unwrap(),
        None,
        vec![],
        false,
    )
    .await;
    assert_eq!(r.ports.len(), n);
    assert!(r.complete, "{:?}", r.notes);
    let known: std::collections::BTreeSet<_> = r
        .ports
        .iter()
        .filter(|p| p.service.identified == Identified::Confirmed)
        .map(|p| p.service.name.clone())
        .collect();
    assert!(
        known.len() >= 10,
        "the test must reach the modules, but only saw {known:?}"
    );
    assert!(serde_json::to_vec(&r).unwrap().len() < 20 << 20);
    porthound::report::html(&r);
}

#[tokio::test]
async fn never_leaves_scope() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let t = Target {
        host: "x".into(),
        ip: "127.0.0.1".parse().unwrap(),
        port: 1,
        proto: Proto::Tcp,
    };
    let net = Net::new(&[t], Duration::from_secs(1), 1, 1);
    let e = net
        .tcp("127.0.0.1".parse().unwrap(), port)
        .await
        .err()
        .unwrap();
    assert!(e.to_string().contains("not in scope"));
}

/// With one connection allowed per host, any code that holds a connection while opening
/// another would wait for itself forever.
#[tokio::test]
async fn one_connection_never_locks_up() {
    let mut targets = vec![];
    for seed in [0usize, 1, 2, 4, 5, 6, 7, 8, 15, 20] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        targets.push(Target {
            host: "localhost".into(),
            ip: "127.0.0.1".parse().unwrap(),
            port: l.local_addr().unwrap().port(),
            proto: Proto::Tcp,
        });
        tokio::spawn(async move {
            let mut keep = vec![];
            while let Ok((mut s, _)) = l.accept().await {
                let _ = s.write_all(SEEDS[seed]).await;
                keep.push(s); // stay silent, but keep the connection open
            }
        });
    }
    let net = Arc::new(Net::new(&targets, Duration::from_millis(30), 8, 1));
    let o = Arc::new(engine::Opts {
        intrusive: true,
        external: true,
        zones: vec![],
        host_time: Duration::from_secs(15),
        hosts_at_once: 1,
        ports_at_once: 16,
        ..Default::default()
    });
    let r = engine::scan(
        targets,
        net,
        o,
        template::builtin().unwrap(),
        None,
        vec![],
        false,
    )
    .await;
    assert!(r.complete, "{:?}", r.notes);
}

/// Some web servers, such as IIS, are too slow to answer the first request after a rest.
#[tokio::test]
async fn slow_first_answer_is_asked_again() {
    // A port where a web server is expected.
    let mut l = None;
    for p in 8100..8200 {
        if let Ok(x) = tokio::net::TcpListener::bind(("127.0.0.1", p)).await {
            l = Some(x);
            break;
        }
    }
    let l = l.expect("a free port");
    let t = Target {
        host: "localhost".into(),
        ip: "127.0.0.1".parse().unwrap(),
        port: l.local_addr().unwrap().port(),
        proto: Proto::Tcp,
    };
    tokio::spawn(async move {
        let mut asked = 0;
        let mut keep = vec![];
        while let Ok((mut s, _)) = l.accept().await {
            let mut b = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_millis(100), s.read(&mut b)).await;
            if matches!(n, Ok(Ok(n)) if b[..n].starts_with(b"GET ")) {
                asked += 1;
                if asked > 1 {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 0\r\n\r\n")
                        .await;
                } else {
                    keep.push(s); // silent, but still open
                }
            }
        }
    });
    let net = Net::new(std::slice::from_ref(&t), Duration::from_millis(1000), 8, 8);
    let (up, s) = porthound::identify::run(&net, &t).await;
    assert!(up);
    assert_eq!(s.name, "http");
    assert_eq!(s.product.as_deref(), Some("Microsoft IIS"));
}
