use prism_core::{Context, Fault, Result, check_range};

#[derive(Clone)]
pub(super) struct Window {
    at: u64,
    count: usize,
    bytes: [u8; 512],
}

impl Window {
    pub fn new() -> Self {
        Self {
            at: 0,
            count: 0,
            bytes: [0; 512],
        }
    }
    // Lookahead returns an out-of-alphabet sentinel at the end of the window.
    pub fn peek(&mut self, c: &mut Context<'_>, at: u64) -> Result<u64> {
        if at >= c.len() {
            return Ok(256);
        }
        if at < self.at || at - self.at >= self.count as u64 {
            self.at = at;
            self.count = (c.len() - at).min(self.bytes.len() as u64) as usize;
            c.read(at, &mut self.bytes[..self.count])?;
        }
        Ok(u64::from(self.bytes[(at - self.at) as usize]))
    }
    pub fn skip(
        &mut self,
        c: &mut Context<'_>,
        mut at: u64,
        accepts: impl Fn(u8) -> bool,
    ) -> Result<u64> {
        while let Ok(byte) = u8::try_from(self.peek(c, at)?) {
            if !accepts(byte) {
                break;
            }
            c.step(at)?;
            at += 1;
        }
        Ok(at)
    }
    pub fn width(&mut self, c: &mut Context<'_>, at: u64) -> Result<u64> {
        let n = match self.peek(c, at)? {
            0..=127 => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return Ok(0),
        };
        check_range(at, n, c.len())?;
        let mut data = [0u8; 4];
        for (i, b) in data.iter_mut().enumerate().take(n as usize) {
            *b = self.peek(c, at + i as u64)? as u8;
        }
        Ok(if core::str::from_utf8(&data[..n as usize]).is_ok() {
            n
        } else {
            0
        })
    }
    pub fn radix(&mut self, c: &mut Context<'_>, at: u64, n: u64, base: u64) -> Result<u64> {
        if n > 64 || !(2..=36).contains(&base) {
            return Err(Fault::invalid(
                "layout.radix",
                at,
                "bad digit count or radix",
            ));
        }
        let mut value = 0u64;
        for pos in at..check_range(at, n, c.len())? {
            let ch = self.peek(c, pos)? as u8 as char;
            let Some(d) = ch.to_digit(base as u32) else {
                return Ok(u64::MAX);
            };
            value = value
                .checked_mul(base)
                .and_then(|v| v.checked_add(d.into()))
                .ok_or_else(|| Fault::overflow(pos))?;
        }
        Ok(value)
    }
}

pub(super) fn scan(c: &mut Context<'_>, mut at: u64, n: u64, b: u64) -> Result<u64> {
    let b = u8::try_from(b).map_err(|_| Fault::overflow(at))?;
    let end = check_range(at, n, c.len())?;
    let mut buf = [0; 256];
    while at < end {
        let take = (end - at).min(buf.len() as u64) as usize;
        c.read(at, &mut buf[..take])?;
        if let Some(i) = buf[..take].iter().position(|x| *x == b) {
            return Ok(n - (end - at) + i as u64);
        }
        at += take as u64;
    }
    Ok(n)
}

pub(super) fn fold(mut n: u64) -> u64 {
    while n > 0xffff {
        n = (n & 0xffff) + (n >> 16)
    }
    n
}

/// Validate both extents up front, including when the first bytes differ.
pub(super) fn same(c: &mut Context<'_>, mut a: u64, mut b: u64, n: u64) -> Result<bool> {
    let end = check_range(a, n, c.len())?;
    check_range(b, n, c.len())?;
    let mut left = [0u8; 256];
    let mut right = [0u8; 256];
    while a < end {
        let count = (end - a).min(left.len() as u64) as usize;
        c.read(a, &mut left[..count])?;
        c.read(b, &mut right[..count])?;
        if left[..count] != right[..count] {
            return Ok(false);
        }
        a += count as u64;
        b += count as u64;
    }
    Ok(true)
}

pub(super) fn sum8(c: &mut Context<'_>, mut at: u64, n: u64) -> Result<u64> {
    let end = check_range(at, n, c.len())?;
    let mut buf = [0u8; 256];
    let mut sum = 0u64;
    while at < end {
        let count = (end - at).min(buf.len() as u64) as usize;
        c.read(at, &mut buf[..count])?;
        let partial: u64 = buf[..count].iter().map(|&b| u64::from(b)).sum();
        sum = sum
            .checked_add(partial)
            .ok_or_else(|| Fault::overflow(at))?;
        at += count as u64;
    }
    Ok(sum)
}

pub(super) fn reduce(
    c: &mut Context<'_>,
    mut at: u64,
    n: u64,
    initial: u64,
    polynomial: Option<u64>,
) -> Result<u64> {
    let end = check_range(at, n, c.len())?;
    let mut data = [0u8; 512];
    let mut acc = initial;
    if polynomial.is_none() {
        acc = fold(acc)
    }
    while at < end {
        let count = (end - at).min(data.len() as u64) as usize;
        c.read(at, &mut data[..count])?;
        if let Some(poly) = polynomial {
            for &b in &data[..count] {
                acc ^= u64::from(b);
                for _ in 0..8 {
                    acc = (acc >> 1) ^ if acc & 1 != 0 { poly } else { 0 }
                }
            }
        } else {
            for pair in data[..count].chunks(2) {
                acc += u64::from(u16::from_be_bytes([
                    pair[0],
                    pair.get(1).copied().unwrap_or_default(),
                ]));
            }
            acc = fold(acc);
        }
        at += count as u64;
    }
    Ok(acc)
}
