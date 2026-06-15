#![allow(unused_mut)]
// I should be at church, but Im raging on a sunday.

// Instead of doing allocations for like copying the input associated authenticated data, we should better take slices and
// streamingly compute the things...
//! Also add streaming support plz.

pub mod ecb {
    // ECB - Electronic Codebook
    pub fn encrypt(plaintext: &mut [u8], bsize: usize, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if plaintext.len() % bsize != 0 {
            return Err("`ecb` operation mode expected alignment with block size.");
        }
        for chunk in plaintext.chunks_mut(bsize) {
            func(chunk);
        }
        Ok(())
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if ciphertext.len() % bsize != 0 {
            return Err("`ecb` operation mode expected alignment with block size.");
        }
        for chunk in ciphertext.chunks_mut(bsize) {
            func(chunk);
        }
        Ok(())
    }
}


pub mod cbc {
    // CBC - Cipher Block Chaining
    pub fn encrypt(plaintext: &mut [u8], bsize: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if plaintext.len() % bsize != 0 {
            return Err("`cbc` operation mode expected alignment with block size.");
        } else if bsize != iv.len() {
            return Err("`cbc` operation mode expected equal values for block size and initialization vector.");
        }
        let mut previous = iv.to_vec();
        for chunk in plaintext.chunks_mut(bsize) {
            for (b, &p) in chunk.iter_mut().zip(previous.iter()) {
                *b ^= p;
            }
            func(chunk);
            previous.copy_from_slice(chunk);
        }
        Ok(())
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if ciphertext.len() % bsize != 0 {
            return Err("`cbc` operation mode expected alignment with block size.");
        } else if bsize != iv.len() {
            return Err("`cbc` operation mode expected equal values for block size and initialization vector.");
        }
        let mut previous = iv.to_vec();
        let mut next = vec![0; bsize];
        for chunk in ciphertext.chunks_mut(bsize) {
            next.copy_from_slice(chunk);
            func(chunk);
            for (b, &p) in chunk.iter_mut().zip(previous.iter()) {
                *b ^= p;
            }
            std::mem::swap(&mut previous, &mut next);
        }
        Ok(())
    }
}


pub fn inc_bytes(value: &mut [u8]) -> bool {
    for byte in value.iter_mut().rev() {
        let (new, overflow) = byte.overflowing_add(1);
        *byte = new;
        if !overflow {
            return false;
        }
    }
    true
}


pub mod ctr {
    // CTR - Counter
    pub fn crypt(text: &mut [u8], bsize: usize, nonce: &[u8], counter: &mut [u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if nonce.len() + counter.len() != bsize {
            return Err("`ctr` operation mode expected block size for counter & nonce concatenation.");
        }
        let mut o = vec![0u8; bsize];
        for chunk in text.chunks_mut(bsize) {
            o[..nonce.len()].copy_from_slice(nonce);
            o[nonce.len()..].copy_from_slice(counter);
            func(&mut o);

            for (b, &p) in chunk.iter_mut().zip(o.iter()) {
                *b ^= p;
            }
            if super::inc_bytes(counter) {
                return Err("`ctr` operation mode counter overflow : fatal.");
            }
        }
        Ok(())
    }

    pub fn encrypt(plaintext: &mut [u8], bsize: usize, nonce: &[u8], counter: &mut [u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        self::crypt(plaintext, bsize, nonce, counter, func)
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, nonce: &[u8], counter: &mut [u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        self::crypt(ciphertext, bsize, nonce, counter, func)
    }
}


pub mod cfb {
    // CFB - Cipher Feedback
    pub fn crypt(text: &mut [u8], bsize: usize, s: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if text.len() % bsize != 0 {
            return Err("`cfb` operation mode expected alignment with block size.");
        } else if bsize % s != 0 {
            return Err("`cfb` operation mode expected alignment with shift amount.")
        } else if bsize != iv.len() {
            return Err("`cfb` operation mode expected equal values for block size and initialization vector.");
        }
        let mut sr = iv.to_vec();
        let mut keystream = vec![0u8; bsize];
        for chunk in text.chunks_mut(bsize) {
            for subchunk in chunk.chunks_mut(s) {
                keystream.copy_from_slice(&sr);
                func(&mut keystream);
                for (b, &k) in subchunk.iter_mut().zip(keystream[..s].iter()) {
                    *b ^= k;
                }
                sr.drain(0..s);
                sr.extend_from_slice(subchunk);
            }
        }
        Ok(())
    }

    pub fn encrypt(plaintext: &mut [u8], bsize: usize, s: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        self::crypt(plaintext, bsize, s, iv, func)
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, s: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        self::crypt(ciphertext, bsize, s, iv, func)
    }
}


pub mod ofb {
    // OFB - Output Feedback
    pub fn crypt(text: &mut [u8], bsize: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if bsize != iv.len() {
            return Err("`ofb` operation mode expected equal values for block size and initialization vector.");
        }
        let mut keystream = iv.to_vec();
        for chunk in text.chunks_mut(bsize) {
            func(&mut keystream);
            for (b, &k) in chunk.iter_mut().zip(keystream.iter()) {
                *b ^= k;
            }
        }
        Ok(())
    }

    pub fn encrypt(plaintext: &mut [u8], bsize: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        self::crypt(plaintext, bsize, iv, func)
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, iv: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        self::crypt(ciphertext, bsize, iv, func)
    }
}


pub fn gf128_add(a: u128, b: u128) -> u128 {
    a ^ b
}


pub fn gf128_mul(mut a: u128, mut b: u128) -> u128 {
    let mut result = 0u128;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        let carry = (a >> 127) & 1;
        a = (a << 1) ^ (if carry != 0 {0x87} else {0}); //  0x87 = x^7 + x^2 + x + 1
        b >>= 1;
    }
    result
}


pub fn ghash(h: u128, data: &[u8]) -> u128 {
    assert_eq!(data.len() % 16, 0);
    let mut y = 0u128;
    for chunk in data.chunks_exact(16) {
        y = gf128_mul(y ^ u128::from_be_bytes(chunk.try_into().unwrap()), h);
    }
    y
}

pub struct Ghash {
    pub y: u128,
    pub h: u128
}

impl Ghash {
    pub fn new(h: u128) -> Self {
        Self {y: 0, h: h}
    }

    pub fn update_bytes(&mut self, data: &[u8]) -> Result<(), &'static str> {
        if data.len() % 16 != 0 {
            return Err("`Ghash.update_bytes` required 16 bytes alignment.");
        }
        for chunk in data.chunks_exact(16) {
            self.y = gf128_mul(self.y ^ u128::from_be_bytes(chunk.try_into().unwrap()), self.h);
        }
        Ok(())
    }

    pub fn digest(&self) -> u128 {
        self.y
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0u8;
    for i in 0..a.len() {
        result |= a[i] ^ b[i];
    }
    result == 0
}

pub mod gcm {
    // GCM - Galois/Counter Mode
    pub fn encrypt(plaintext: &mut [u8], bsize: usize, iv: &[u8], aad: &[u8], tag: &mut [u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if bsize != 16 {
            return Err("`gcm` operation mode expected 16 bytes block size.");
        } else if iv.len() > 16 {
            return Err("`gcm` operation mode expected at most 16 bytes initialization vector.");
        }
        static ZEROES: [u8; 16] = [0u8; 16];

        let mut h = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        func(&mut h);

        let mut j = [0u8; 16];
        if iv.len() == 12 {
            j[..12].copy_from_slice(iv);
            j[15] = 1;
        } else {
            let mut piv = iv.to_vec();
            piv.extend_from_slice(&ZEROES[..(16 - (piv.len() % 16))]);
            piv.extend_from_slice(&ZEROES);
            let pivl = piv.len();
            piv[pivl - 1 - 8..].copy_from_slice(&((iv.len() as u64) << 3).to_be_bytes());
            j.copy_from_slice(&super::ghash(u128::from_be_bytes(h.try_into().unwrap()), &piv).to_be_bytes());
        }

        let mut s = [0u8; 16];
        s.copy_from_slice(&j);
        func(&mut s);

        let mut cb = [0u8; 16];
        cb.copy_from_slice(&j);
        for chunk in plaintext.chunks_mut(16) {
            func(&mut cb);
            for (b, &k) in chunk.iter_mut().zip(cb.iter()) {
                *b ^= k;
            }
            if super::inc_bytes(&mut j[12..]) {
                return Err("`gcm` operation mode counter overflow : fatal.");
            }
            cb.copy_from_slice(&j);
        }
        let mut gh = super::Ghash::new(u128::from_be_bytes(h));

        let mut data = aad.to_vec();
        data.extend_from_slice(&ZEROES[..(16 - (data.len() % 16)) % 16]);
        let la = aad.len();
        if la > 0x1fffffffffffffff {
            return Err("`gcm::encrypt` additional authenticated data too big.");
        }
        gh.update_bytes(&data)?;

        data = plaintext.to_vec();
        data.extend_from_slice(&ZEROES[..(16 - (data.len() % 16)) % 16]);
        let lb: usize = plaintext.len();
        if lb > 0x1fffffffffffffff {
            return Err("`gcm::encrypt` plaintext too big.");
        }
        gh.update_bytes(&data)?;
        data = vec![0u8; 16];
        data.copy_from_slice(&(((la as u128) << 67) | ((lb as u128) << 3)).to_be_bytes());
        gh.update_bytes(&data)?;
        let u = gh.digest();
        tag.copy_from_slice(&(u ^ u128::from_be_bytes(s)).to_be_bytes()[..tag.len()]);
        Ok(())
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, iv: &[u8], aad: &[u8], tag: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if bsize != 16 {
            return Err("`gcm` operation mode expected 16 bytes block size.");
        } else if iv.len() > 16 {
            return Err("`gcm` operation mode expected at most 16 bytes initialization vector.");
        }
        static ZEROES: [u8; 16] = [0u8; 16];

        let mut h = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        func(&mut h);

        let mut j = [0u8; 16];
        if iv.len() == 12 {
            j[..12].copy_from_slice(iv);
            j[15] = 1;
        } else {
            let mut piv = iv.to_vec();
            piv.extend_from_slice(&ZEROES[..(16 - (piv.len() % 16))]);
            piv.extend_from_slice(&ZEROES);
            let pivl = piv.len();
            piv[pivl - 1 - 8..].copy_from_slice(&((iv.len() as u64) << 3).to_be_bytes());
            j.copy_from_slice(&super::ghash(u128::from_be_bytes(h.try_into().unwrap()), &piv).to_be_bytes());
        }
        let mut s = [0u8; 16];
        s.copy_from_slice(&j);
        func(&mut s);

        let mut gh = super::Ghash::new(u128::from_be_bytes(h));

        let mut data = aad.to_vec();
        data.extend_from_slice(&ZEROES[..(16 - (data.len() % 16)) % 16]);
        let la = aad.len();
        if la > 0x1fffffffffffffff {
            return Err("`gcm::encrypt` additional authenticated data too big.");
        }
        gh.update_bytes(&data)?;

        data = ciphertext.to_vec();
        data.extend_from_slice(&ZEROES[..(16 - (data.len() % 16)) % 16]);
        let lb: usize = ciphertext.len();
        if lb > 0x1fffffffffffffff {
            return Err("`gcm::encrypt` plaintext too big.");
        }
        gh.update_bytes(&data)?;
        data = vec![0u8; 16];
        data.copy_from_slice(&(((la as u128) << 67) | ((lb as u128) << 3)).to_be_bytes());
        gh.update_bytes(&data)?;
        let u = gh.digest();
        if !super::ct_eq(tag, &((u ^ u128::from_be_bytes(s)) & !((1u128 << (tag.len() << 3)) - 1)).to_be_bytes()[..tag.len()]) {
            return Err("`gcm::decrypt` tag mismatch : fatal.");
        }
        let mut cb = [0u8; 16];
        cb.copy_from_slice(&j);
        for chunk in ciphertext.chunks_mut(16) {
            func(&mut cb);
            for (b, &k) in chunk.iter_mut().zip(cb.iter()) {
                *b ^= k;
            }
            if super::inc_bytes(&mut j[12..]) {
                return Err("`gcm` operation mode counter overflow : fatal.");
            }
            cb.copy_from_slice(&j);
        }
        Ok(())
    }
}

pub fn cbc_mac(data: &[u8], bsize: usize, tag: &mut [u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {

    if data.len() % bsize != 0 {
        return Err("`cbc_mac` required alignment with block size.");
    } else if tag.len() != bsize {
        return Err("`cbc_mac` required tag allocation of block size.");
    } else if data.is_empty() {
        return Err("`cbc_mac` required non-empty data.")
    }
    let mut iv = vec![0u8; bsize];
    for chunk in data.chunks_exact(bsize) {
        for (b, &p) in iv.iter_mut().zip(chunk.iter()) {
            *b ^= p;
        }
        func(&mut iv);
    }
    tag.copy_from_slice(&iv);

    Ok(())
}

pub struct CbcMac<'a, F: FnMut(&mut [u8])> {
    pub func: &'a mut F,
    pub y: Vec<u8>
}

impl<'a, F: FnMut(&mut [u8])> CbcMac<'a, F> {
    pub fn new(iv: &[u8], func: &'a mut F) -> Self {
        Self {func: func, y: iv.to_vec()}
    }

    pub fn update_bytes(&mut self, data: &[u8]) -> Result<(), &'static str> {
        if data.len() % self.y.len() != 0 {
            return Err("`CbcMac.update_bytes` expected byte alignment with block size.");
        }
        for chunk in data.chunks_exact(self.y.len()) {
            for (b, &p) in self.y.iter_mut().zip(chunk.iter()) {
                *b ^= p;
            }
            (self.func)(&mut self.y);
        }
        Ok(())
    }

    pub fn digest(&self, tag: &mut [u8]) -> bool {
        if tag.len() != self.y.len() {
            return false;
        }
        tag.copy_from_slice(&self.y);
        true
    }
}


pub mod ccm {
    // CCM - Counter CBC-MAC
    pub fn encrypt(plaintext: &mut [u8], bsize: usize, nonce: &[u8], aad: &[u8], tag: &mut [u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if bsize != 16 {
            return Err("`ccm` operation mode expected 16 bytes block size.");
        } else if !matches!(nonce.len(), 7 | 8 | 9 | 10 | 11 | 12 | 13) {
            return Err("`ccm` operation mode expected 7 | 8 | 9 | 10 | 11 | 12 | 13 bytes nonce.");
        } else if !matches!(tag.len(), 4 | 6 | 8 | 10 | 12 | 14 | 16) {
            return Err("`ccm` operation mode expected 4 | 6 | 8 | 10 | 12 | 14 | 16 bytes tag.");
        } else if plaintext.len() as u128 > (1 << ((15 - nonce.len() as u128) << 3)) - 1 {
            return Err("`ccm` operation mode plaintext too long for nonce.")
        } else if plaintext.len() > u64::MAX as usize {
            return Err("`ccm` operation mode plaintext too long.")
        } else if aad.len() > u64::MAX as usize {
            return Err("`ccm` operation mode additional authenticated data too long.")
        }
        static ZEROES: [u8; 16] = [0u8; 16];

        let mut cbcmac = super::CbcMac::new(&vec![0u8; 16], func);

        let mut b = vec![0u8; 16];
        b[0] = ((if !aad.is_empty() {1} else {0}) << 6) | (((tag.len() as u8 - 2) >> 1) << 3) | (14 - nonce.len() as u8);
        b[1..nonce.len() + 1].copy_from_slice(nonce);
        b[nonce.len() + 1..].copy_from_slice(&(plaintext.len() as u128).to_be_bytes()[15 - nonce.len()..]);
        cbcmac.update_bytes(&b)?;

        b = Vec::<u8>::with_capacity(aad.len());
        if !aad.is_empty() {
            if 1 <= aad.len() && aad.len() < 0x10000 - 0x100 {
                b.push(0);
                b.extend_from_slice(&(aad.len() as u16).to_be_bytes());
            } else if 0x10000 - 0x100 <= aad.len() && aad.len() < 0x100000000 {
                b.extend_from_slice(&[0xff, 0xfe]);
                b.extend_from_slice(&(aad.len() as u32).to_be_bytes());
            } else {
                b.extend_from_slice(&[0xff, 0xff]);
                b.extend_from_slice(&(aad.len() as u64).to_be_bytes());
            }
            b.extend_from_slice(aad);
            b.extend_from_slice(&ZEROES[..(16 - (b.len() % 16)) % 16]);
            cbcmac.update_bytes(&b)?;
        }

        b = Vec::<u8>::with_capacity(plaintext.len());
        b.copy_from_slice(plaintext);
        b.extend_from_slice(&ZEROES[..(16 - (plaintext.len() % 16)) % 16]);
        cbcmac.update_bytes(&b)?;

        let mut u = [0u8; 16];
        cbcmac.digest(&mut u);

        let mut b = [0u8; 16];
        b[0] = 14 - nonce.len() as u8;
        b[1..nonce.len() + 1].copy_from_slice(nonce);
        let mut a = [0u8; 16];
        a.copy_from_slice(&b);
        func(&mut a);
        for (byteref, &p) in a.iter_mut().zip(u.iter()) {
            *byteref ^= p;
        }
        tag.copy_from_slice(&a[..tag.len()]);

        b[15] = 1;
        for chunk in plaintext.chunks_mut(16) {
            let mut a = vec![0u8; 16];
            a.copy_from_slice(&b);
            func(&mut a);
            for (byteref, &p) in chunk.iter_mut().zip(a.iter()) {
                *byteref ^= p;
            }
            if super::inc_bytes(&mut b[nonce.len() + 1..]) {
                return Err("`ccm::decrypt` counter overflow : fatal.");
            }
        }

        Ok(())
    }

    pub fn decrypt(ciphertext: &mut [u8], bsize: usize, nonce: &[u8], aad: &[u8], tag: &[u8], func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if bsize != 16 {
            return Err("`ccm` operation mode expected 16 bytes block size.");
        } else if !matches!(nonce.len(), 7 | 8 | 9 | 10 | 11 | 12 | 13) {
            return Err("`ccm` operation mode expected 7 | 8 | 9 | 10 | 11 | 12 | 13 bytes nonce.");
        } else if !matches!(tag.len(), 4 | 6 | 8 | 10 | 12 | 14 | 16) {
            return Err("`ccm` operation mode expected 4 | 6 | 8 | 10 | 12 | 14 | 16 bytes tag.");
        } else if ciphertext.len() as u128 > (1 << ((15 - nonce.len() as u128) << 3)) - 1 {
            return Err("`ccm` operation mode plaintext too long for nonce.")
        } else if ciphertext.len() > u64::MAX as usize {
            return Err("`ccm` operation mode plaintext too long.")
        } else if aad.len() > u64::MAX as usize {
            return Err("`ccm` operation mode additional authenticated data too long.")
        }
        static ZEROES: [u8; 16] = [0u8; 16];

        let mut b = [0u8; 16];
        b[0] = 14 - nonce.len() as u8;
        b[1..nonce.len() + 1].copy_from_slice(nonce);
        b[15] = 1;
        for chunk in ciphertext.chunks_mut(16) {
            let mut a = vec![0u8; 16];
            a.copy_from_slice(&b);
            func(&mut a);
            for (byteref, &p) in chunk.iter_mut().zip(a.iter()) {
                *byteref ^= p;
            }
            if super::inc_bytes(&mut b[nonce.len() + 1..]) {
                return Err("`ccm::decrypt` counter overflow : fatal.");
            }
        }

        let mut cbcmac = super::CbcMac::new(&vec![0u8; 16], func);

        let mut c = vec![0u8; 16];
        c[0] = ((if !aad.is_empty() {1} else {0}) << 6) | (((tag.len() as u8 - 2) >> 1) << 3) | (14 - nonce.len() as u8);
        c[1..nonce.len() + 1].copy_from_slice(nonce);
        c[nonce.len() + 1..].copy_from_slice(&(ciphertext.len() as u128).to_be_bytes()[15 - nonce.len()..]);
        cbcmac.update_bytes(&c)?;

        c = Vec::<u8>::with_capacity(aad.len());
        if !aad.is_empty() {
            if 1 <= aad.len() && aad.len() < 0x10000 - 0x100 {
                c.push(0);
                c.extend_from_slice(&(aad.len() as u16).to_be_bytes());
            } else if 0x10000 - 0x100 <= aad.len() && aad.len() < 0x100000000 {
                c.extend_from_slice(&[0xff, 0xfe]);
                c.extend_from_slice(&(aad.len() as u32).to_be_bytes());
            } else {
                c.extend_from_slice(&[0xff, 0xff]);
                c.extend_from_slice(&(aad.len() as u64).to_be_bytes());
            }
            c.extend_from_slice(aad);
            c.extend_from_slice(&ZEROES[..(16 - (c.len() % 16)) % 16]);
            cbcmac.update_bytes(&c)?;
        }

        c = Vec::<u8>::with_capacity(ciphertext.len());
        c.copy_from_slice(ciphertext);
        c.extend_from_slice(&ZEROES[..(16 - (ciphertext.len() % 16)) % 16]);
        cbcmac.update_bytes(&c)?;

        let mut u = [0u8; 16];
        cbcmac.digest(&mut u);

        b[nonce.len() + 1..].copy_from_slice(&ZEROES[..15 - nonce.len()]);
        let mut a = [0u8; 16];
        a.copy_from_slice(&b);
        func(&mut a);
        for (byteref, &p) in a.iter_mut().zip(u.iter()) {
            *byteref ^= p;
        }

        if !super::ct_eq(&a[..tag.len()], tag) {
            return Err("`ccm::decrypt` tag mismatch : fatal.");
        }

        Ok(())
    }
}


pub fn left_shift_bytes(bytes: &mut [u8], mut bitshift: usize) -> u8{
    let byteshift = bitshift / 8;
    if byteshift >= bytes.len() {
        bytes.fill(0);
        return 0u8;
    }
    bitshift %= 8;
    bytes.copy_within(byteshift.., 0);
    let l = bytes.len();
    bytes[l - byteshift..].fill(0);

    let mut carry = 0u8;
    if bitshift > 0 {
        for i in (0..bytes.len() - byteshift).rev() {
            let nbyte = (bytes[i] << bitshift) | carry;
            carry = bytes[i] >> (8 - bitshift);
            bytes[i] = nbyte;
        }
    }
    carry
}


pub fn cmac(message: &[u8], bsize: usize, tag: &mut [u8], r: u8, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {

    if tag.len() != bsize {
        return Err("`cmac` block size with tag length mismatch.");
    }

    let mut k2 = vec![0u8; bsize];
    func(&mut k2);
    let mut carry = left_shift_bytes(&mut k2, 1);
    if carry != 0 {
        k2[bsize - 1] ^= r;
    }
    let mut k1 = k2.to_vec();
    carry = left_shift_bytes(&mut k2, 1);
    if carry != 0 {
        k2[bsize - 1] ^= r;
    }

    let mut x = vec![0u8; bsize];
    if message.len() / bsize >= 2 {
        for chunk in message[..message.len() / bsize - 1].chunks_exact(bsize) {
            for (byteref, &p) in x.iter_mut().zip(chunk.iter()) {
                *byteref ^= p;
            }
            func(&mut x);
        }
    }
    
    let mut buffer = vec![0u8; bsize];
    buffer[..message.len() % bsize].copy_from_slice(&message[(message.len() / bsize) * bsize..]);
    if !message.is_empty() && message.len() % bsize == 0 {
        for (byteref, &p) in buffer.iter_mut().zip(k1.iter()) {
            *byteref ^= p;
        }
    } else {
        buffer[message.len() % bsize] = 0x80;
        for (byteref, &p) in buffer.iter_mut().zip(k2.iter()) {
            *byteref ^= p;
        }
    }

    for (byteref, &p) in x.iter_mut().zip(buffer.iter()) {
        *byteref ^= p;
    }
    func(&mut x);

    tag.copy_from_slice(&x);

    Ok(())
}

pub mod xts {
    // XTS - XEX-based Tweaked-codebook mode with ciphertext Stealing.
    pub fn crypt(sector: &mut [u8], bsize: usize, sindex: u128, func1: &mut impl FnMut(&mut [u8]), func2: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        if bsize != 16 {
            return Err("`xts` operation mode expected 16 bytes block size.");
        }
        let m = sector.len() / bsize;
        let r = sector.len() % bsize;

        let mut tweak = vec![0u8; bsize];
        tweak.copy_from_slice(&sindex.to_be_bytes());
        func2(&mut tweak);

        for chunk in sector[.. bsize * if r == 0 {m} else {m.saturating_sub(1)}].chunks_mut(bsize) {
            for (byteref, &p) in chunk.iter_mut().zip(tweak.iter()) {
                *byteref ^= p;
            }
            func1(chunk);
            for (byteref, &p) in chunk.iter_mut().zip(tweak.iter()) {
                *byteref ^= p;
            }
            let ntweak = super::gf128_mul(u128::from_be_bytes(tweak[..16].try_into().unwrap()), 2).to_be_bytes();
            tweak.copy_from_slice(&ntweak);
        }

        if r > 0 {
            let (first, second) = sector.split_at_mut(m * bsize);
            for (byteref, &p) in first[(m -1) * bsize..m * bsize].iter_mut().zip(tweak.iter()) {
                *byteref ^= p;
            }
            func1(&mut first[(m -1) * bsize..m * bsize]);
            for (byteref, &p) in first[(m -1) * bsize..m * bsize].iter_mut().zip(tweak.iter()) {
                *byteref ^= p;
            }

            let mut buffer = [0u8; 16];
            buffer[..r].copy_from_slice(&second);
            second.copy_from_slice(&first[(m -1) * bsize..(m - 1) * bsize + r]);
            first[(m -1) * bsize..(m - 1) * bsize + r].copy_from_slice(&buffer[..r]);

            for (byteref, &p) in first[(m -1) * bsize..m * bsize].iter_mut().zip(tweak.iter()) {
                *byteref ^= p;
            }
            func1(&mut first[(m -1) * bsize..m * bsize]);
            for (byteref, &p) in first[(m -1) * bsize..m * bsize].iter_mut().zip(tweak.iter()) {
                *byteref ^= p;
            }
        }

        Ok(())
    }

    pub fn encrypt(sector: &mut [u8], bsize: usize, sindex: u128, func1: &mut impl FnMut(&mut [u8]), func2: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        crypt(sector, bsize, sindex, func1, func2)
    }

    pub fn decrypt(sector: &mut [u8], bsize: usize, sindex: u128, func1: &mut impl FnMut(&mut [u8]), func2: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {
        crypt(sector, bsize, sindex, func1, func2)
    }
}


pub mod kw {
    //! KW - Key Wrapping.
    pub fn encrypt(plaintext: &mut Vec<u8>, bsize: usize, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {

        if plaintext.len() % 8 != 0 {
            return Err("`kw` operation mode required 8 byte alignement.");
        } else if plaintext.len() < 16 {
            return Err("`kw` operation mode expected at least 2 8 byte blocks.");
        } else if bsize != 16 {
            return Err("`kw` operation mode required 16 bytes block size.")
        }
        plaintext.resize(plaintext.len() + 8, 0);
        plaintext.rotate_right(8);

        let mut a = 0xA6A6A6A6A6A6A6A6u64;
        for j in 0..6 {
            for chunk in plaintext[8..].chunks_mut(8) {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a.to_be_bytes());
                b[8..].copy_from_slice(chunk);
                func(&mut b);
                a = u64::from_be_bytes(b[..8].try_into().unwrap());
                chunk.copy_from_slice(&b[8..]);
            }
        }
        plaintext[..8].copy_from_slice(&a.to_be_bytes());

        Ok(())
    }

    pub fn decrypt(ciphertext: &mut Vec<u8>, bsize: usize, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {

        if ciphertext.len() % 8 != 0 {
            return Err("`kw` operation mode required 8 byte alignement.");
        } else if ciphertext.len() / 8 < 3 {
            return Err("`kw` operation mode expected at least 2 8 byte blocks.");
        } else if bsize != 16 {
            return Err("`kw` operation mode required 16 bytes block size.")
        }
        let mut a = u64::from_be_bytes(ciphertext[..8].try_into().unwrap());
        for j in 0..6 {
            for chunk in ciphertext[8..].chunks_mut(8).rev() {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a.to_be_bytes());
                b[8..].copy_from_slice(chunk);
                func(&mut b);
                a = u64::from_be_bytes(b[..8].try_into().unwrap());
                chunk.copy_from_slice(&b[8..]);
            }
        }
        if a != 0xA6A6A6A6A6A6A6A6u64 {
            return Err("`kw` operation mode data corrupted : fatal.");
        }
        ciphertext[..8].fill(0);
        ciphertext.rotate_left(8);
        ciphertext.resize(ciphertext.len() - 8, 0);

        Ok(())
    }
}





pub mod kwp {
    //! KWP - Key Wrapping with Padding.
    pub fn encrypt(plaintext: &mut Vec<u8>, bsize: usize, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {

        static ZEROES: [u8; 8] = [0u8; 8];

        if bsize != 16 {
            return Err("`kwp` operation mode required 16 bytes block size.")
        } else if plaintext.len() > u32::MAX as usize {
            return Err("`kwp` operation mode too big to fit.");
        }
        let l = plaintext.len();
        plaintext.resize(l + 16, 0);
        plaintext.rotate_right(16);
        plaintext[8..12].copy_from_slice(&[0xA6, 0x59, 0x59, 0xA6]);
        plaintext[12..16].copy_from_slice(&(l as u32).to_be_bytes());
        plaintext.push(0x80);
        plaintext.extend_from_slice(&ZEROES[..(8 - (plaintext.len() % 8)) % 8]);
        
        let mut a = 0xA6A6A6A6A6A6A6A6u64;
        for j in 0..6 {
            for chunk in plaintext[8..].chunks_mut(8) {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a.to_be_bytes());
                b[8..].copy_from_slice(chunk);
                func(&mut b);
                a = u64::from_be_bytes(b[..8].try_into().unwrap());
                chunk.copy_from_slice(&b[8..]);
            }
        }
        plaintext[..8].copy_from_slice(&a.to_be_bytes());

        Ok(())
    }

    pub fn decrypt(ciphertext: &mut Vec<u8>, bsize: usize, func: &mut impl FnMut(&mut [u8])) -> Result<(), &'static str> {

        static ZEROES: [u8; 8] = [0u8; 8];

        if ciphertext.len() % 8 != 0 {
            return Err("`kwp` operation mode required 8 byte alignement.");
        } else if ciphertext.len()  < 16 {
            return Err("`kwp` operation mode expected at least 16 bytes.");
        } else if bsize != 16 {
            return Err("`kwp` operation mode required 16 bytes block size.")
        }
        let mut a = u64::from_be_bytes(ciphertext[..8].try_into().unwrap());
        for j in 0..6 {
            for chunk in ciphertext[8..].chunks_mut(8).rev() {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a.to_be_bytes());
                b[8..].copy_from_slice(chunk);
                func(&mut b);
                a = u64::from_be_bytes(b[..8].try_into().unwrap());
                chunk.copy_from_slice(&b[8..]);
            }
        }
        if a != 0xA6A6A6A6A6A6A6A6u64 {
            return Err("`kwp` operation mode corrupted : fatal.");
        } else if u32::from_be_bytes(ciphertext[8..12].try_into().unwrap()) != 0xA65959A6u32 {
            return Err("`kwp` operation mode invalid header magic value : fatal.");
        }
        let l = u32::from_be_bytes(ciphertext[12..16].try_into().unwrap()) as usize;
        let cl = ciphertext.len();
        if ciphertext.len() - 16 < l {
            return Err("`kwp` operation mode invalid header length value : fatal.");
        } else if ciphertext[l + 16] != 0x80 || !super::ct_eq(&ciphertext[l + 17..], &ZEROES[..cl - l - 17]) {
            return Err("`kwp` operation mode invalid padding : fatal.");
        }
        ciphertext.rotate_left(16);
        ciphertext.resize(l as usize, 0);

        Ok(())
    }
}


pub mod ff1 {
    // to be implemented
}


pub mod ff31 {
    // same here
}




pub mod eax {

}


pub mod ocb { // RFC 7253


}


pub mod siv {


}


pub mod gcmsiv {


}


pub mod xex {


}


pub mod eme {


}

pub mod hctr {


}

pub mod hch {


}


pub mod iapm {

}

pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}


/*

NOTE: add ghash in the hashes-rs create plz.

*/