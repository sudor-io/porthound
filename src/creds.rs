//! Logins for authenticated scanning. They come from a file, never the command line, are
//! sent only to the hosts listed beside them, and never reach reports or templates.
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

/// A password. It has no Debug or Display output, so it cannot be printed by accident.
#[derive(Clone, Default)]
pub struct Secret(String);
impl Secret {
    pub fn new(s: &str) -> Self {
        Secret(s.into())
    }
    pub fn get(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("(hidden)")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLogin {
    user: String,
    password: Option<String>,
    password_env: Option<String>,
    password_file: Option<PathBuf>,
    key: Option<PathBuf>,
    #[serde(default)]
    accept_new_host_key: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    hosts: Vec<String>,
    ssh: Option<RawLogin>,
    windows: Option<RawLogin>,
}

#[derive(Clone, Debug)]
pub struct Login {
    pub user: String,
    pub password: Option<Secret>,
    /// Private key file. With a key, the password unlocks the key.
    pub key: Option<PathBuf>,
    pub accept_new_host_key: bool,
    /// Whether this login worked: None until a server has answered.
    state: Arc<tokio::sync::Mutex<Option<bool>>>,
}

/// The server said that the name, the password or the account itself is no good.
#[derive(Debug)]
pub struct BadLogin(pub &'static str);
impl std::fmt::Display for BadLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for BadLogin {}

impl Login {
    /// Runs a login attempt with a domain account. One wrong password tried on many machines
    /// would lock the account, so the first attempt runs alone, and a refusal ends it for the
    /// whole scan. An account written as `.\name` is local to each machine and is always tried.
    pub async fn attempt<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        if self.user.starts_with(".\\") {
            return f.await;
        }
        let mut state = self.state.lock().await;
        match *state {
            Some(true) => {
                drop(state);
                return f.await;
            }
            Some(false) => bail!(
                "this login was refused earlier in this scan, so it was not sent again. That could lock the account"
            ),
            None => {}
        }
        let r = f.await;
        match &r {
            Ok(_) => *state = Some(true),
            Err(e) if e.is::<BadLogin>() => *state = Some(false),
            Err(_) => {} // no verdict on the password, so the next machine may try
        }
        r
    }
}

#[derive(Clone, Debug)]
enum Hosts {
    Net(ipnet::IpNet),
    Name(String),
}

#[derive(Clone, Debug)]
struct Entry {
    hosts: Vec<Hosts>,
    ssh: Option<Login>,
    windows: Option<Login>,
}

#[derive(Clone, Debug, Default)]
pub struct Creds(Vec<Entry>);

fn login(r: RawLogin, dir: &Path, private: bool) -> Result<Login> {
    if [
        r.password.is_some(),
        r.password_env.is_some(),
        r.password_file.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count()
        > 1
    {
        bail!("use only one of password, password_env and password_file");
    }
    let password = if let Some(p) = r.password {
        if !private {
            bail!("this file holds a password but other users can read it; run: chmod 600 on it");
        }
        Some(p)
    } else if let Some(e) = &r.password_env {
        Some(
            std::env::var(e)
                .ok()
                .filter(|v| !v.is_empty())
                .with_context(|| format!("environment variable {e} is not set"))?,
        )
    } else if let Some(f) = &r.password_file {
        let f = dir.join(f);
        Some(
            std::fs::read_to_string(&f)
                .with_context(|| f.display().to_string())?
                .trim_end_matches(['\r', '\n'])
                .to_string(),
        )
    } else {
        None
    };
    if password.is_none() && r.key.is_none() {
        bail!("login '{}' needs a password or a key", r.user);
    }
    Ok(Login {
        user: r.user,
        password: password.map(Secret),
        key: r.key.map(|k| dir.join(k)),
        accept_new_host_key: r.accept_new_host_key,
        state: Default::default(),
    })
}

impl Creds {
    pub fn load(p: &Path) -> Result<Creds> {
        let t = std::fs::read_to_string(p).with_context(|| p.display().to_string())?;
        #[cfg(unix)]
        let private = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(p)?) & 0o077 == 0;
        #[cfg(not(unix))]
        let private = true;
        Self::parse(&t, p.parent().unwrap_or(Path::new(".")), private)
            .with_context(|| p.display().to_string())
    }

    fn parse(t: &str, dir: &Path, private: bool) -> Result<Creds> {
        // The parser's own message could repeat a line with a password in it.
        let raw: Vec<RawEntry> = serde_yaml_ng::from_str(t).map_err(|e| {
            anyhow::anyhow!(
                "not a valid credentials file{}",
                e.location()
                    .map(|l| format!(" (line {})", l.line()))
                    .unwrap_or_default()
            )
        })?;
        let mut out = vec![];
        for e in raw {
            if e.hosts.is_empty() {
                bail!("'hosts' is empty; say where this login may be used");
            }
            if e.windows.as_ref().is_some_and(|w| w.key.is_some()) {
                bail!("a windows login needs a password, not a key");
            }
            let hosts = e
                .hosts
                .iter()
                .map(|h| {
                    h.parse()
                        .map(Hosts::Net)
                        .or_else(|_| h.parse::<IpAddr>().map(|i| Hosts::Net(i.into())))
                        .unwrap_or_else(|_| Hosts::Name(h.to_lowercase()))
                })
                .collect();
            out.push(Entry {
                hosts,
                ssh: e.ssh.map(|l| login(l, dir, private)).transpose()?,
                windows: e.windows.map(|l| login(l, dir, private)).transpose()?,
            });
        }
        Ok(Creds(out))
    }

    fn find(&self, host: &str, ip: IpAddr, f: impl Fn(&Entry) -> Option<&Login>) -> Option<&Login> {
        let host = host.to_lowercase();
        self.0
            .iter()
            .filter(|e| {
                e.hosts.iter().any(|h| match h {
                    Hosts::Net(n) => n.contains(&ip),
                    Hosts::Name(n) => {
                        *n == host
                            || n.strip_prefix('*')
                                .is_some_and(|s| s.starts_with('.') && host.ends_with(s))
                    }
                })
            })
            .find_map(f)
    }
    pub fn ssh(&self, host: &str, ip: IpAddr) -> Option<&Login> {
        self.find(host, ip, |e| e.ssh.as_ref())
    }
    pub fn windows(&self, host: &str, ip: IpAddr) -> Option<&Login> {
        self.find(host, ip, |e| e.windows.as_ref())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_and_hidden() {
        let t = "- hosts: [10.0.0.0/24, '*.corp.lab']\n  ssh: { user: scan, password: hunter2 }\n";
        let c = Creds::parse(t, Path::new("."), true).unwrap();
        let ip = |s: &str| s.parse().unwrap();
        assert_eq!(
            c.ssh("x", ip("10.0.0.9"))
                .unwrap()
                .password
                .as_ref()
                .unwrap()
                .get(),
            "hunter2"
        );
        assert!(c.ssh("a.corp.lab", ip("9.9.9.9")).is_some());
        assert!(c.ssh("evilcorp.lab", ip("9.9.9.9")).is_none());
        assert!(c.windows("x", ip("10.0.0.9")).is_none());
        assert!(!format!("{c:?}").contains("hunter2"));
        assert!(
            Creds::parse(t, Path::new("."), false).is_err(),
            "readable by others"
        );
        let e = Creds::parse(
            "- hosts: [a]\n  ssh: { user: x, pasword: hunter2 }",
            Path::new("."),
            true,
        )
        .unwrap_err();
        assert!(!format!("{e:#}").contains("hunter2"));
    }
    #[tokio::test]
    async fn a_refused_login_is_sent_once() {
        let sent = std::sync::atomic::AtomicU32::new(0);
        let load = |u: &str| {
            Creds::parse(
                &format!("- hosts: [10.0.0.0/8]\n  windows: {{ user: '{u}', password: x }}"),
                Path::new("."),
                true,
            )
            .unwrap()
        };
        for (user, want) in [("CORP\\a", 1), ("a", 1), (".\\a", 20)] {
            sent.store(0, std::sync::atomic::Ordering::SeqCst);
            let c = load(user);
            futures_all((1..=20).map(|i| {
                let l = c.windows("h", IpAddr::from([10, 0, 0, i])).unwrap();
                l.attempt(async {
                    sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Err::<(), _>(BadLogin("no").into())
                })
            }))
            .await;
            assert_eq!(
                sent.load(std::sync::atomic::Ordering::SeqCst),
                want,
                "{user}"
            );
        }
        // A network error says nothing about the password.
        let c = load("CORP\\a");
        let l = c.windows("h", IpAddr::from([10, 0, 0, 1])).unwrap();
        assert!(
            l.attempt(async { Err::<(), _>(anyhow::anyhow!("timeout")) })
                .await
                .is_err()
        );
        assert!(l.attempt(async { Ok(()) }).await.is_ok());
    }
    /// Polls all of them together, as a scan of many machines does.
    async fn futures_all<F: Future>(f: impl Iterator<Item = F>) {
        let mut v: Vec<_> = f.map(Box::pin).collect();
        std::future::poll_fn(|cx| {
            v.retain_mut(|f| f.as_mut().poll(cx).is_pending());
            if v.is_empty() {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await
    }
}
