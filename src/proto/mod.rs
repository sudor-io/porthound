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
