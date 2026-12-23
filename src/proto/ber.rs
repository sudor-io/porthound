//! Small BER/DER reader and writer, enough for LDAP, SNMP, Kerberos and CredSSP.
pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    match body.len() {
        n @ 0..=127 => o.push(n as u8),
        n @ 128..=255 => o.extend([0x81, n as u8]),
        n @ 256..=65535 => o.extend([0x82, (n >> 8) as u8, n as u8]),
        n => o.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    o.extend(body);
    o
}
pub fn cat(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(tag, &parts.concat())
}
pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    cat(0x30, parts)
}
pub fn octets(b: &[u8]) -> Vec<u8> {
    tlv(4, b)
}
pub fn int(v: u32) -> Vec<u8> {
    num(2, v)
}
pub fn num(tag: u8, v: u32) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut s = b.iter().position(|&x| x != 0).unwrap_or(3);
    if b[s] & 0x80 != 0 {
        if s == 0 {
            return tlv(tag, &[&[0], &b[..]].concat());
        }
        s -= 1;
    }
    tlv(tag, &b[s..])
}

/// Iterates over the elements in a buffer. Stops at the first malformed one.
#[derive(Clone)]
pub struct Items<'a>(pub &'a [u8]);
impl<'a> Iterator for Items<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let (h, n) = header(self.0)?;
        let body = self.0.get(h..h.checked_add(n)?)?;
        let tag = self.0[0];
        self.0 = &self.0[h + n..];
        Some((tag, body))
    }
}

/// (header length, body length)
pub fn header(b: &[u8]) -> Option<(usize, usize)> {
    let l = *b.get(1)? as usize;
    if l < 0x80 {
        return Some((2, l));
    }
    let n = l & 0x7f;
    if n == 0 || n > 4 {
        return None;
    }
    Some((
        2 + n,
        b.get(2..2 + n)?
            .iter()
            .fold(0usize, |a, &x| a << 8 | x as usize),
    ))
}

pub fn uint(b: &[u8]) -> Option<u64> {
    (!b.is_empty() && b.len() <= 8).then(|| b.iter().fold(0u64, |a, &x| a << 8 | x as u64))
}

/// Follow a path of tags down into nested elements.
pub fn find<'a>(b: &'a [u8], path: &[u8]) -> Option<&'a [u8]> {
    path.iter()
        .try_fold(b, |b, t| Items(b).find(|(g, _)| g == t).map(|(_, v)| v))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip() {
        for v in [0, 1, 127, 128, 255, 256, 65535, 0x7fffffff, 0xffffffff] {
            let e = int(v);
            assert_eq!(uint(Items(&e).next().unwrap().1), Some(v as u64));
        }
        let big = octets(&[7; 70000]);
        assert_eq!(Items(&big).next().unwrap().1.len(), 70000);
    }
    #[test]
    fn hostile() {
        for b in [
            &b""[..],
            b"\x30",
            b"\x30\x84\xff\xff\xff\xff",
            b"\x30\x80",
            b"\x04\x05ab",
        ] {
            assert!(Items(b).next().is_none());
        }
    }
}
