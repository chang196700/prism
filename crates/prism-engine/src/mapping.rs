//! Project a logical field selection back to its original source intervals.
use crate::{Inspection, Node, Range};
use prism_core::{Category, Fault, Id, Result, Source, check_range};

impl Node {
    /// Length in the byte space of the field. A bit field covers its containing bytes.
    pub fn byte_len(&self) -> u64 {
        let stored = self.logical.as_ref().map_or_else(
            || {
                self.spans
                    .iter()
                    .fold(0u64, |len, s| len.saturating_add(s.len))
            },
            |m| m.span.len,
        );
        self.content_len.map_or(stored, |len| len.min(stored))
    }
    /// Byte subranges of concatenations skip framing bytes. A decompressed selection
    /// always maps to its complete compressed envelope, explicitly marked approximate.
    pub fn source_ranges(&self, start: u64, length: u64) -> Result<Vec<Range>> {
        let stop = check_range(start, length, self.byte_len())?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let mut result = Vec::new();
        self.each_segment(start, stop, |r| {
            result.push(r);
            Ok(())
        })?;
        Ok(result)
    }
    fn each_segment(
        &self,
        start: u64,
        stop: u64,
        mut accept: impl FnMut(Range) -> Result<()>,
    ) -> Result<()> {
        if self.logical.is_some() {
            for &r in &self.spans {
                accept(r)?
            }
            return Ok(());
        }
        let mut base = 0u64;
        for &r in &self.spans {
            let lo = start.saturating_sub(base).min(r.len);
            let hi = stop.saturating_sub(base).min(r.len);
            if lo < hi {
                let mut part = r;
                part.offset += lo;
                part.len = hi - lo;
                if r.width > 0 {
                    let first = (r.bit as u64).max(lo * 8);
                    let last = (r.bit as u64 + r.width as u64).min(hi * 8);
                    part.bit = (first % 8) as u8;
                    part.width = last.saturating_sub(first) as u8;
                }
                accept(part)?
            }
            base = base
                .checked_add(r.len)
                .ok_or_else(|| Fault::overflow(r.offset))?;
            if base >= stop {
                break;
            }
        }
        Ok(())
    }
    /// Many logical positions may refer to one byte. No exact reverse position
    /// exists inside the variable-length compressed representation.
    pub fn logical_offsets(&self, offset: u64) -> Vec<u64> {
        let mut matches = Vec::new();
        let mut base = 0u64;
        for s in &self.spans {
            if !s.approximate
                && s.contains(offset, None)
                && let Some(pos) = base.checked_add(offset - s.offset)
                && self.content_len.is_none_or(|len| pos < len)
            {
                matches.push(pos)
            }
            base = base.saturating_add(s.len)
        }
        matches
    }
}
impl Inspection {
    /// Read a bounded logical window into the caller's storage, without flattening
    /// the entire field. Use the same immutable input that produced this report.
    pub fn read_field(
        &self,
        source: &dyn Source,
        id: Id,
        start: u64,
        dst: &mut [u8],
    ) -> Result<()> {
        let n = self
            .node(id)
            .ok_or_else(|| Fault::invalid("field.id", 0, "unknown field"))?;
        let end = check_range(start, dst.len() as u64, n.byte_len())?;
        if source.len() != self.size {
            return Err(Fault::new(
                Category::Input,
                "input.changed",
                0,
                "source size differs from report",
            ));
        }
        source.verify()?;
        if let Some(data) = self.decoded_bytes(id) {
            dst.copy_from_slice(&data[start as usize..end as usize]);
            return Ok(());
        }
        let mut k = 0;
        n.each_segment(start, end, |span| {
            let next = k + span.len as usize;
            source.read_at(span.offset, &mut dst[k..next])?;
            k = next;
            Ok(())
        })?;
        source.verify()
    }
}
