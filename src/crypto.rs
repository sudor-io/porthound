//! Old algorithms that Windows and database logins still need. Not for protecting data.
use ring::{digest, hmac};

pub fn md4(d: &[u8]) -> [u8; 16] {
    let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut m = d.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend((d.len() as u64 * 8).to_le_bytes());
    for b in m.chunks(64) {
        let x: Vec<u32> = b
            .chunks(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        let [mut a, mut b, mut c, mut d] = s;
        for i in 0..48 {
            let (f, k, r) = match i / 16 {
                0 => ((b & c) | (!b & d), i, [3, 7, 11, 19][i % 4]),
                1 => (
                    ((b & c) | (b & d) | (c & d)).wrapping_add(0x5a827999),
                    i % 4 * 4 + (i - 16) / 4,
                    [3, 5, 9, 13][i % 4],
                ),
                _ => (
                    (b ^ c ^ d).wrapping_add(0x6ed9eba1),
                    [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i - 32],
                    [3, 9, 11, 15][i % 4],
                ),
            };
            let t = a.wrapping_add(f).wrapping_add(x[k]).rotate_left(r);
            (a, d, c, b) = (d, c, b, t);
        }
        for (s, v) in s.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut o = [0; 16];
    s.iter()
        .enumerate()
        .for_each(|(i, w)| o[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes()));
    o
}

pub fn md5(d: &[u8]) -> [u8; 16] {
    ::md5::compute(d).0
}

pub fn hmac_md5(key: &[u8], d: &[u8]) -> [u8; 16] {
    let mut k = if key.len() > 64 {
        md5(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let pad = |x: u8| k.iter().map(|b| b ^ x).collect::<Vec<u8>>();
    md5(&[pad(0x5c), md5(&[&pad(0x36)[..], d].concat()).to_vec()].concat())
}

pub fn hmac_sha256(key: &[u8], d: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), d)
        .as_ref()
        .to_vec()
}

pub fn sha1(d: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, d)
        .as_ref()
        .to_vec()
}

pub fn sha512(d: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA512, d).as_ref().to_vec()
}

pub fn aes_cmac(key: &[u8; 16], d: &[u8]) -> Vec<u8> {
    use cmac::{KeyInit, Mac};
    let mut m = cmac::Cmac::<aes::Aes128>::new_from_slice(key).expect("16 byte key");
    m.update(d);
    m.finalize().into_bytes().to_vec()
}

/// VNC mirrors the bits of every key byte.
pub fn vnc_response(password: &str, challenge: &[u8; 16]) -> Vec<u8> {
    use des::cipher::{BlockCipherEncrypt, KeyInit};
    let mut k = [0u8; 8];
    password
        .bytes()
        .take(8)
        .enumerate()
        .for_each(|(i, b)| k[i] = b.reverse_bits());
    let c = des::Des::new_from_slice(&k).expect("8 byte key");
    challenge
        .chunks(8)
        .flat_map(|b| {
            let mut a: [u8; 8] = b.try_into().unwrap();
            c.encrypt_block((&mut a).into());
            a
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::hex;
    #[test]
    fn known_answers() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(
            hex(&md4(b"message digest")),
            "d9130a8164549fe818874806e1c7014b"
        );
        assert_eq!(
            hex(&hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        // RFC 4493
        let k = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(hex(&aes_cmac(&k, b"")), "bb1d6929e95937287fa37d129b756746");
    }
}
