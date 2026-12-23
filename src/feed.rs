//! Signed updates for templates and vulnerability data.
//!
//! A feed is a folder on any web server: `index.json`, `index.sig` and the files it lists.
//! The signature covers the index; the index holds the hash of every file. The serial number
//! only goes up, so an old index cannot be played back to hide newer checks.
use crate::{model::*, template, vulndb};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
struct Entry {
    name: String,
    sha256: String,
    size: u64,
}

#[derive(Serialize, Deserialize)]
struct Index {
    format: u32,
    serial: u64,
    /// The oldest PortHound that can read these files.
    min_version: String,
    files: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Config {
    url: String,
    public_key: String,
    #[serde(default)]
    serial: u64,
}

fn config() -> PathBuf {
    vulndb::data_dir().join("feed.json")
}

/// Where installed feed templates live.
pub fn templates() -> PathBuf {
    vulndb::data_dir().join("feed/templates")
}

/// Only plain names in known places. This also stops `../`.
fn allowed(n: &str) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.len() < 100
            && !s.starts_with('.')
            && s.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
            })
    };
    n == "vulndb.json"
        || n.strip_prefix("templates/")
            .is_some_and(|x| x.ends_with(".yaml") && plain(x))
        || n.strip_prefix("systems/")
            .is_some_and(|x| x.ends_with(".json") && plain(x))
}

pub fn keygen(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let k = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .ok()
        .context("could not make a key")?;
    let p = Ed25519KeyPair::from_pkcs8(k.as_ref())
        .ok()
        .context("could not read the new key")?;
    let secret = dir.join("feed.key");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    use std::io::Write;
    o.open(&secret)
        .with_context(|| format!("{} (an existing key is never replaced)", secret.display()))?
        .write_all(B64.encode(k.as_ref()).as_bytes())?;
    println!(
        "Private key: {} (keep it secret, and keep a backup)\nPublic key:  {}",
        secret.display(),
        B64.encode(p.public_key())
    );
    Ok(())
}

/// Checks the files in `from`, then writes a signed feed to `to`.
pub fn build(key: &Path, from: &Path, to: &Path) -> Result<()> {
    let k = B64
        .decode(
            std::fs::read_to_string(key)
                .with_context(|| key.display().to_string())?
                .trim(),
        )
        .context("not a feed key")?;
    let k = Ed25519KeyPair::from_pkcs8(&k)
        .ok()
        .context("not a feed key")?;
    let t = from.join("templates");
    if t.is_dir() {
        template::unique(&template::load(&t)?)?;
    }
    let mut files = vec![];
    for d in ["", "templates", "systems"] {
        for e in std::fs::read_dir(from.join(d)).into_iter().flatten() {
            let e = e?;
            if !e.file_type()?.is_file() {
                continue;
            }
            let n = e.file_name().to_string_lossy().into_owned();
            let n = if d.is_empty() { n } else { format!("{d}/{n}") };
            if !allowed(&n) {
                bail!(
                    "'{n}' cannot be in a feed; allowed: templates/*.yaml, systems/*.json, vulndb.json (lower case names)"
                );
            }
            let b = std::fs::read(e.path())?;
            vulndb::save(&to.join(&n), &b)?;
            files.push(Entry {
                name: n,
                sha256: hex(&sha256(&b)),
                size: b.len() as u64,
            });
        }
    }
    if files.is_empty() {
        bail!("no files for a feed in {}", from.display());
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let old = std::fs::read(to.join("index.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Index>(&b).ok())
        .map_or(0, |i| i.serial);
    let i = Index {
        format: 1,
        serial: now().max(old + 1),
        min_version: env!("CARGO_PKG_VERSION").into(),
        files,
    };
    let b = serde_json::to_vec_pretty(&i)?;
    vulndb::save(&to.join("index.sig"), B64.encode(k.sign(&b)).as_bytes())?;
    vulndb::save(&to.join("index.json"), &b)?;
    println!(
        "Feed with {} files written to {}. Upload that folder to a web server.",
        i.files.len(),
        to.display()
    );
    Ok(())
}

pub fn add(url: &str, public_key: &str) -> Result<()> {
    // A local folder is allowed too, for testing and for networks without internet.
    if !url.starts_with("https://") && !Path::new(url).is_absolute() {
        bail!("the feed must be an https:// address or the full path of a folder");
    }
    if B64.decode(public_key).ok().is_none_or(|k| k.len() != 32) {
        bail!("that is not a feed public key");
    }
    // The same publisher at a new address must not be able to go back to old files.
    let old = std::fs::read(config())
        .ok()
        .and_then(|b| serde_json::from_slice::<Config>(&b).ok())
        .filter(|c| c.public_key == public_key)
        .map_or(0, |c| c.serial);
    vulndb::save(
        &config(),
        &serde_json::to_vec_pretty(&Config {
            url: url.trim_end_matches('/').into(),
            public_key: public_key.into(),
            serial: old,
        })?,
    )?;
    println!("Feed saved. Run 'porthound feed update' to install it.");
    Ok(())
}

fn get(base: &str, name: &str) -> Result<Vec<u8>> {
    if base.starts_with("https://") {
        vulndb::download(&format!("{base}/{name}"))
    } else {
        std::fs::read(Path::new(base).join(name)).with_context(|| name.to_string())
    }
}

fn check(index: &[u8], sig: &[u8], key: &str, have: u64) -> Result<Index> {
    let sig = B64
        .decode(std::str::from_utf8(sig)?.trim())
        .context("bad signature file")?;
    if UnparsedPublicKey::new(&ED25519, B64.decode(key)?)
        .verify(index, &sig)
        .is_err()
    {
        bail!("the feed's signature is wrong. Nothing was installed");
    }
    let i: Index = serde_json::from_slice(index).context("bad feed index")?;
    if i.format != 1 || vulndb::compare(env!("CARGO_PKG_VERSION"), &i.min_version).is_lt() {
        bail!(
            "this feed needs PortHound {} or newer",
            clean(&i.min_version, 20)
        );
    }
    if i.serial < have {
        bail!("the feed is older than the one installed. Nothing was changed");
    }
    if let Some(f) = i.files.iter().find(|f| !allowed(&f.name)) {
        bail!(
            "the feed has a file with a forbidden name: '{}'",
            clean(&f.name, 80)
        );
    }
    Ok(i)
}

pub fn update() -> Result<()> {
    let p = config();
    let mut c: Config = serde_json::from_slice(
        &std::fs::read(&p).context("no feed is set up; use 'porthound feed add URL KEY'")?,
    )
    .with_context(|| p.display().to_string())?;
    let i = check(
        &get(&c.url, "index.json")?,
        &get(&c.url, "index.sig")?,
        &c.public_key,
        c.serial,
    )?;
    if i.serial == c.serial {
        println!("Already up to date.");
        return Ok(());
    }
    let home = vulndb::data_dir();
    // Everything is downloaded and checked first. Only then is anything replaced.
    let fresh = home.join("feed.new");
    let _ = std::fs::remove_dir_all(&fresh);
    std::fs::create_dir_all(fresh.join("templates"))?;
    let mut data = vec![];
    for f in &i.files {
        let b = get(&c.url, &f.name)?;
        if b.len() as u64 != f.size || hex(&sha256(&b)) != f.sha256 {
            bail!(
                "'{}' does not match the signed index. Nothing was installed",
                f.name
            );
        }
        vulndb::save(&fresh.join(&f.name), &b)?;
        if !f.name.starts_with("templates/") {
            data.push(f.name.clone());
        }
    }
    let n = template::load(&fresh.join("templates"))?;
    template::unique(&n)?;
    for d in data {
        std::fs::create_dir_all(home.join(&d).parent().unwrap())?;
        std::fs::rename(fresh.join(&d), home.join(&d))?;
    }
    let live = home.join("feed");
    let _ = std::fs::remove_dir_all(&live);
    std::fs::rename(&fresh, &live)?;
    c.serial = i.serial;
    vulndb::save(&p, &serde_json::to_vec_pretty(&c)?)?;
    println!(
        "Installed {} templates and {} data files.",
        n.len(),
        i.files
            .iter()
            .filter(|f| !f.name.starts_with("templates/"))
            .count()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        for n in [
            "templates/a-b.yaml",
            "vulndb.json",
            "systems/debian-13.json",
        ] {
            assert!(allowed(n), "{n}");
        }
        for n in [
            "../x",
            "templates/../x.yaml",
            "templates/.x.yaml",
            "templates/a/b.yaml",
            "/etc/passwd",
            "systems/x.yaml",
            "feed.json",
            "templates/a.sh",
            "",
        ] {
            assert!(!allowed(n), "{n}");
        }
    }
    #[test]
    fn signatures() {
        let k = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let p = B64.encode(k.public_key());
        let i = format!(
            r#"{{"format":1,"serial":5,"min_version":"{}","files":[]}}"#,
            env!("CARGO_PKG_VERSION")
        );
        let s = B64.encode(k.sign(i.as_bytes()));
        assert!(check(i.as_bytes(), s.as_bytes(), &p, 4).is_ok());
        assert!(
            check(i.as_bytes(), s.as_bytes(), &p, 6).is_err(),
            "rollback"
        );
        assert!(
            check(i.replace('5', "7").as_bytes(), s.as_bytes(), &p, 4).is_err(),
            "changed"
        );
    }
}
