//! Protocol clients. Each writes facts; none of them decides what is a problem.
pub mod ber;
pub mod databases;
pub mod dcerpc;
pub mod files;
pub mod http;
pub mod infra;
pub mod ldap;
pub mod ntlm;
pub mod rdp;
pub mod smb;
pub mod ssh;
pub mod text;
pub mod winrpc;

/// Bounds-checked little/big endian reads over untrusted bytes.
pub struct Rd<'a>(pub &'a [u8]);
impl<'a> Rd<'a> {
    pub fn at(&self, o: usize, n: usize) -> Option<&'a [u8]> {
        self.0.get(o..o.checked_add(n)?)
    }
    pub fn u8(&self, o: usize) -> Option<u8> {
        self.0.get(o).copied()
    }
    pub fn u16(&self, o: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.at(o, 2)?.try_into().ok()?))
    }
    pub fn u32(&self, o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.at(o, 4)?.try_into().ok()?))
    }
    pub fn u64(&self, o: usize) -> Option<u64> {
        Some(u64::from_le_bytes(self.at(o, 8)?.try_into().ok()?))
    }
    pub fn b16(&self, o: usize) -> Option<u16> {
        Some(u16::from_be_bytes(self.at(o, 2)?.try_into().ok()?))
    }
    pub fn b32(&self, o: usize) -> Option<u32> {
        Some(u32::from_be_bytes(self.at(o, 4)?.try_into().ok()?))
    }
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

pub fn from_utf16(b: &[u8]) -> String {
    String::from_utf16_lossy(
        &b.chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    )
}

/// Windows file time to Unix seconds.
pub fn filetime(t: u64) -> Option<u64> {
    (t / 10_000_000).checked_sub(11_644_473_600)
}

/// Seconds that a server's clock is ahead of ours. Takes times such as 20261225020436.0Z.
pub fn clock_offset(s: &str) -> Option<i64> {
    Some(utc(s)? - crate::model::now() as i64)
}

fn utc(s: &str) -> Option<i64> {
    let n = |a: usize, b: usize| {
        s.get(a..b)
            .filter(|x| x.bytes().all(|c| c.is_ascii_digit()))?
            .parse::<i64>()
            .ok()
    };
    let (y, m, d) = (n(0, 4)?, n(4, 6)?, n(6, 8)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days since 1970, counting years from March so that leap days come last.
    let (y, m) = if m < 3 { (y - 1, m + 9) } else { (y, m - 3) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some(days * 86400 + n(8, 10)? * 3600 + n(10, 12)? * 60 + n(12, 14)?)
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        for (s, t) in [
            ("19700101000000Z", 0),
            ("20000229235959Z", 951_868_799),
            ("20261225020436.0Z", 1_798_164_276),
        ] {
            assert_eq!(super::utc(s), Some(t), "{s}");
        }
        for s in [
            "",
            "2026",
            "20261325020436Z",
            "2026122502é436Z",
            "+0261225020436Z",
        ] {
            assert_eq!(super::utc(s), None, "{s}");
        }
    }
}
