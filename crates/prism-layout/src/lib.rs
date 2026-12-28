//! Read-only interpreter for compiled Prism layouts. No allocation, host I/O,
//! native extension dispatch or format registry. The same program runs from
//! immutable flash or from the host compiler's owned byte buffer.
#![no_std]
#![forbid(unsafe_code)]
mod input;
#[doc(hidden)]
pub mod op;
mod vm;
use op::*;
use prism_core::{Capabilities, Category, Context, Event, Evidence, Fault, Limits, Memory, Result};

pub type Parameters<'a> = &'a [(&'a str, u64)];

#[derive(Clone, Copy, Debug)]
pub struct Program<'a> {
    code: &'a [u8],
    rom: Option<&'static [u8]>,
}
fn bad() -> Fault {
    Fault::new(
        Category::Schema,
        "layout.code",
        0,
        "invalid layout instruction or operand",
    )
}
impl<'a> Program<'a> {
    pub const fn from_rom(code: &'static [u8]) -> Self {
        Self {
            code,
            rom: Some(code),
        }
    }
    pub fn new(code: &'a [u8]) -> Self {
        Self { code, rom: None }
    }
    pub fn capabilities(self) -> Capabilities {
        let flags = self.code.get(4).copied().unwrap_or_default();
        Capabilities {
            probe: flags & HAS_PROBE != 0,
            validate: flags & HAS_CHECK != 0,
            allocation_free: true,
        }
    }
    pub fn probe(self, prefix: &[u8], size: u64) -> Option<Evidence<'a>> {
        if !self.capabilities().probe {
            return None;
        }
        let memory = Memory(&prefix[..prefix.len().min(4096)]);
        let mut sink = |_: Event<'_>| Ok(());
        let mut ctx = Context::new(
            &memory,
            &mut sink,
            Limits {
                max_steps: 32768,
                max_read: 16384,
                max_fields: 0,
                ..Limits::default()
            },
        );
        self.execute(&mut ctx, &[], Some(size)).ok().flatten()
    }
    pub fn read(self, ctx: &mut Context<'_>, params: Parameters<'_>) -> Result<()> {
        if self.execute(ctx, params, None)?.is_some() {
            return Err(bad());
        }
        Ok(())
    }
    fn execute(
        self,
        ctx: &mut Context<'_>,
        params: Parameters<'_>,
        probe: Option<u64>,
    ) -> Result<Option<Evidence<'a>>> {
        if !self.code.starts_with(MAGIC) || self.code.len() < HEADER || params.len() > REGISTERS {
            return Err(bad());
        }
        let offset = u32::from_le_bytes(self.code[5..9].try_into().map_err(|_| bad())?) as usize;
        if !(HEADER..self.code.len()).contains(&offset) {
            return Err(bad());
        }
        let mut state = vm::Vm::new(
            self,
            ctx,
            probe.unwrap_or_else(|| ctx.len()),
            probe.map_or(offset, |_| HEADER),
        );
        let result = if probe.is_none() && self.code[4] & HAS_CALL != 0 {
            vm::with_frames(&mut state, ctx, params)
        } else {
            state.run(ctx, params, &mut [])
        };
        result.map_err(|e| {
            if state.line != 0 {
                e.located(prism_core::Definition {
                    line: state.line,
                    column: 1,
                    index: state.module,
                    rule: false,
                })
            } else {
                e
            }
        })
    }
}

// The compiler and VM use a single endian-independent representation. We
// bounds-check every fetch, including data compiled outside the current build.
struct Cursor<'a> {
    program: Program<'a>,
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or_else(bad)?;
        let bytes = self.program.code.get(self.at..end).ok_or_else(bad)?;
        self.at = end;
        Ok(bytes)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn short(&mut self) -> Result<usize> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| bad())?) as usize)
    }
    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| bad())?,
        ))
    }
    fn wide(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| bad())?,
        ))
    }
    fn string(&mut self) -> Result<&'a str> {
        let len = self.short()?;
        core::str::from_utf8(self.take(len)?).map_err(|_| bad())
    }
    fn static_string(&self, start: usize) -> Option<&'static str> {
        core::str::from_utf8(self.program.rom?.get(start + 2..self.at)?).ok()
    }
    fn target(&mut self) -> Result<usize> {
        let pos = self.word()? as usize;
        if !(HEADER..self.program.code.len()).contains(&pos) {
            return Err(bad());
        }
        Ok(pos)
    }
}
