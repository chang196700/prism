use super::{Fault, Id, Result, Span, Vm};
use flate2::{Decompress, FlushDecompress, Status};

/// An immutable window in the original input or a single decompression result.
/// A substream changes the origin for KSY seeks but preserves absolute source offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct View {
    pub storage: Option<usize>,
    pub begin: u64,
    pub len: u64,
    pub raw: Span,
}
impl View {
    pub fn source(len: u64) -> Self {
        Self {
            storage: None,
            begin: 0,
            len,
            raw: Span::bytes(0, len),
        }
    }
    pub fn loc(self, i: u64) -> u64 {
        if self.storage.is_none() {
            self.begin.saturating_add(i)
        } else {
            self.raw.offset
        }
    }
    pub fn sub(self, at: u64, len: u64) -> Result<Self> {
        if at > self.len || len > self.len - at {
            return Err(Fault::truncated(self.loc(self.len)));
        }
        let begin = self.begin + at;
        Ok(Self {
            storage: self.storage,
            begin,
            len,
            raw: if self.storage.is_none() {
                Span::bytes(begin, len)
            } else {
                self.raw
            },
        })
    }
    pub fn logical(self) -> Span {
        Span::bytes(self.begin, self.len)
    }
}
#[derive(Debug, Clone, Copy)]
pub(super) struct Cursor {
    pub view: View,
    pub pos: u64,
    pub bit: u8,
}
impl Cursor {
    pub fn new(view: View) -> Self {
        Self {
            view,
            pos: 0,
            bit: 0,
        }
    }
    pub fn at(self) -> u64 {
        self.view.loc(self.pos)
    }
    pub fn eof(self) -> bool {
        self.pos >= self.view.len
    }
    pub fn align(&mut self) {
        if self.bit > 0 {
            self.pos += 1;
            self.bit = 0
        }
    }
    pub fn seek(&mut self, n: u64) -> Result<()> {
        if n > self.view.len {
            return Err(Fault::truncated(self.view.loc(self.view.len)));
        }
        self.pos = n;
        self.bit = 0;
        Ok(())
    }
    pub fn take(&mut self, n: u64) -> Result<View> {
        self.align();
        let sub = self.view.sub(self.pos, n)?;
        self.pos += n;
        Ok(sub)
    }
    pub fn consumed(self, end: Self) -> Result<View> {
        let stop = end.pos + u64::from(end.bit != 0);
        self.view.sub(
            self.pos,
            stop.checked_sub(self.pos)
                .ok_or_else(|| Fault::overflow(self.at()))?,
        )
    }
}
pub(super) struct Decoded {
    pub owner: Id,
    pub bytes: Vec<u8>,
}

impl Vm<'_, '_, '_> {
    pub(super) fn read(&mut self, v: View, off: u64, dst: &mut [u8]) -> Result<()> {
        let sub = v.sub(off, dst.len() as u64)?;
        if let Some(i) = v.storage {
            self.ctx.account(sub.raw.offset, sub.len)?;
            dst.copy_from_slice(
                &self.decoded[i].bytes[sub.begin as usize..(sub.begin + sub.len) as usize],
            );
            Ok(())
        } else {
            self.ctx.read(sub.begin, dst)
        }
    }
    pub(super) fn text_credit(&mut self, at: u64, n: u64) -> Result<usize> {
        if n > self.ctx.limits().max_text.saturating_sub(self.text_bytes) as u64 {
            return Err(Fault::limit(at, "schema text budget exhausted"));
        }
        self.text_bytes += n as usize;
        Ok(n as usize)
    }
    pub(super) fn text(&mut self, v: View, encoding: &str) -> Result<String> {
        let n = self.text_credit(v.raw.offset, v.len)?;
        let mut bytes = vec![0; n];
        self.read(v, 0, &mut bytes)?;
        let bad = Fault::invalid("schema.encoding", v.raw.offset, "malformed encoded text");
        let s = match encoding {
            "ASCII" if !bytes.is_ascii() => return Err(bad),
            "UTF-8" | "ASCII" => String::from_utf8(bytes).map_err(|_| bad)?,
            "ISO-8859-1" => bytes.iter().copied().map(char::from).collect(),
            "UTF-16BE" | "UTF-16LE" => {
                if n % 2 != 0 {
                    return Err(bad);
                }
                let it = bytes.chunks_exact(2).map(|p| {
                    if encoding == "UTF-16BE" {
                        u16::from_be_bytes([p[0], p[1]])
                    } else {
                        u16::from_le_bytes([p[0], p[1]])
                    }
                });
                char::decode_utf16(it)
                    .collect::<std::result::Result<String, _>>()
                    .map_err(|_| bad)?
            }
            _ => {
                return Err(Fault::new(
                    prism_core::Category::Schema,
                    "schema.encoding",
                    v.raw.offset,
                    "unsupported character set",
                ));
            }
        };
        if s.len() > n {
            self.text_credit(v.raw.offset, (s.len() - n) as u64)?;
        }
        Ok(s)
    }
    pub(super) fn bits(&mut self, io: usize, width: u8, lsb: bool) -> Result<(u64, Span, Span)> {
        let c = self.streams[io];
        let logical = Span::bits(c.view.begin + c.pos, c.bit, width, lsb);
        let mut buf = [0u8; 9];
        self.read(c.view, c.pos, &mut buf[..logical.len as usize])?;
        let mut number = 0u64;
        for i in 0..width {
            let bit = c.bit + i;
            let index = if lsb { bit % 8 } else { 7 - bit % 8 };
            let b = u64::from((buf[(bit / 8) as usize] >> index) & 1);
            if lsb {
                number |= b << i
            } else {
                number = (number << 1) | b
            }
        }
        let total = c.bit + width;
        self.streams[io].pos += u64::from(total / 8);
        self.streams[io].bit = total % 8;
        Ok((
            number,
            if c.view.storage.is_some() {
                c.view.raw
            } else {
                logical
            },
            logical,
        ))
    }
    pub(super) fn terminated(
        &mut self,
        view: View,
        term: u8,
        required: bool,
    ) -> Result<(View, u64)> {
        let mut buf = [0; 256];
        let mut pos = 0;
        while pos < view.len {
            let n = (view.len - pos).min(buf.len() as u64) as usize;
            self.read(view, pos, &mut buf[..n])?;
            if let Some(i) = buf[..n].iter().position(|&b| b == term) {
                let len = pos + i as u64;
                return Ok((view.sub(0, len)?, len + 1));
            }
            pos += n as u64;
        }
        if required {
            return Err(Fault::truncated(view.loc(view.len)));
        }
        Ok((view, view.len))
    }
    pub(super) fn inflate(&mut self, view: View) -> Result<View> {
        let mut decoder = Decompress::new(true);
        let mut bytes = Vec::new();
        let mut input = [0; 8192];
        let mut out = [0; 8192];
        let mut start = 0;
        let mut end = 0;
        let invalid = Fault::invalid(
            "schema.zlib",
            view.raw.offset,
            "invalid or incomplete zlib stream",
        );
        loop {
            self.ctx.step(view.raw.offset)?;
            let pos = decoder.total_in();
            if start == end && pos < view.len {
                end = (view.len - pos).min(input.len() as u64) as usize;
                start = 0;
                self.read(view, pos, &mut input[..end])?;
            }
            let before = decoder.total_out();
            let status = decoder
                .decompress(&input[start..end], &mut out, FlushDecompress::None)
                .map_err(|_| invalid)?;
            let produced = (decoder.total_out() - before) as usize;
            let consumed = (decoder.total_in() - pos) as usize;
            if produced
                > self
                    .ctx
                    .limits()
                    .max_decoded
                    .saturating_sub(self.decoded_bytes)
            {
                return Err(Fault::limit(
                    view.raw.offset,
                    "zlib output budget exhausted",
                ));
            }
            self.decoded_bytes += produced;
            bytes.extend_from_slice(&out[..produced]);
            start += consumed;
            if status == Status::StreamEnd {
                break;
            }
            if produced == 0 && consumed == 0 {
                return Err(invalid);
            }
        }
        let id = self.decoded.len();
        let result = View {
            storage: Some(id),
            begin: 0,
            len: bytes.len() as u64,
            raw: view.raw.coarse(),
        };
        self.decoded.push(Decoded { owner: 0, bytes });
        Ok(result)
    }
    pub(super) fn map(&mut self, id: Id, view: View, logical: Span) -> Result<()> {
        if let Some(i) = view.storage {
            let space = &mut self.decoded[i];
            if space.owner == 0 {
                self.ctx.decoded(id, "zlib", &space.bytes)?;
                space.owner = id;
            }
            self.ctx.mapping(id, space.owner, logical)?;
        }
        Ok(())
    }
}
