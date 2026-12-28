use super::{Cursor, Parameters, Program, bad, input, op::*};
use prism_core::{
    Category, Confidence, Context, Endian, Evidence, Fault, Field, Id, Name, Result, Severity,
    Span, Value, check_range,
};

struct Stack<const N: usize> {
    items: [u64; N],
    len: usize,
}
impl<const N: usize> Stack<N> {
    fn new() -> Self {
        Self {
            items: [0; N],
            len: 0,
        }
    }
    fn push(&mut self, v: u64) -> Result<()> {
        *self
            .items
            .get_mut(self.len)
            .ok_or_else(|| Fault::limit(0, "expression stack exhausted"))? = v;
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Result<u64> {
        self.len = self.len.checked_sub(1).ok_or_else(bad)?;
        Ok(self.items[self.len])
    }
    fn take<const M: usize>(&mut self) -> Result<[u64; M]> {
        self.len = self.len.checked_sub(M).ok_or_else(bad)?;
        self.items[self.len..self.len + M]
            .try_into()
            .map_err(|_| bad())
    }
}

fn order(n: u64) -> Result<Endian> {
    match n {
        0 => Ok(Endian::Big),
        1 => Ok(Endian::Little),
        _ => Err(bad()),
    }
}
fn narrow(v: u64) -> Result<u8> {
    v.try_into().map_err(|_| bad())
}
fn id(v: u64) -> Result<Id> {
    v.try_into().map_err(|_| bad())
}

pub(super) struct Vm<'a> {
    code: Cursor<'a>,
    vars: [u64; REGISTERS],
    initialized: u128,
    values: Stack<64>,
    window: input::Window,
    text: [u8; 256],
    text_len: usize,
    at: u64,
    pub(super) line: u32,
    pub(super) module: u32,
}

// A nonrecursive table never reserves a recursion stack. Calls are iterative,
// including nested grammars, with explicit saves of just the live registers.
#[inline(never)]
pub(super) fn with_frames<'a>(
    state: &mut Vm<'a>,
    ctx: &mut Context<'_>,
    params: Parameters<'_>,
) -> Result<Option<Evidence<'a>>> {
    state.run(ctx, params, &mut [0; 640])
}

impl<'a> Vm<'a> {
    pub(super) fn new(program: Program<'a>, ctx: &Context<'_>, size: u64, at: usize) -> Self {
        let mut vars = [0; REGISTERS];
        vars[SIZE as usize] = size;
        vars[AVAILABLE as usize] = ctx.len();
        let initialized = (1 << (LAST + 1)) - 1;
        Self {
            code: Cursor { program, at },
            vars,
            initialized,
            values: Stack::new(),
            window: input::Window::new(),
            text: [0; 256],
            text_len: 0,
            at: 0,
            line: 0,
            module: 0,
        }
    }
    fn get(&self, r: u8) -> Result<u64> {
        let value = *self.vars.get(r as usize).ok_or_else(bad)?;
        if self.initialized & (1 << r) == 0 {
            return Err(Fault::new(
                Category::Schema,
                "layout.unset",
                self.at,
                "uninitialized layout variable",
            ));
        }
        Ok(value)
    }
    fn set(&mut self, r: u8, v: u64) -> Result<()> {
        if r == DISCARD {
            return Ok(());
        }
        if r < LAST {
            return Err(bad());
        }
        *self.vars.get_mut(r as usize).ok_or_else(bad)? = v;
        self.initialized |= 1 << r;
        Ok(())
    }
    pub(super) fn run(
        &mut self,
        ctx: &mut Context<'_>,
        params: Parameters<'_>,
        saved: &mut [u64],
    ) -> Result<Option<Evidence<'a>>> {
        let mut sp = 0usize;
        let mut depth = 0u16;
        let mut calls = 0u16;
        let mut matched = 0;
        // One explicit record boundary. Only failed layout assertions and
        // bounds checks may unwind to it. I/O, sink and budget errors propagate.
        let mut recovery = None;
        loop {
            ctx.step(self.at)?;
            let op = self.code.byte()?;
            let value = match op {
                END | ARGS_DONE => {
                    if sp != 0 || depth != 0 || self.values.len != 0 {
                        return Err(bad());
                    }
                    if matched != params.len() {
                        return Err(Fault::new(
                            Category::Schema,
                            "layout.parameter",
                            0,
                            "unknown or duplicate parameter",
                        ));
                    }
                    if op == END {
                        return Ok(None);
                    }
                    continue;
                }
                LINE => {
                    self.module = self.code.byte()?.into();
                    self.line = self.code.word()?;
                    continue;
                }
                LOAD => {
                    let r = self.code.byte()?;
                    self.get(r)?
                }
                STORE | PARAM => {
                    let to = self.code.byte()?;
                    let mut value = self.values.pop()?;
                    if op == PARAM {
                        let name = self.code.string()?;
                        if let Some((_, n)) = params.iter().find(|(k, _)| *k == name) {
                            value = *n;
                            matched += 1;
                        }
                    }
                    self.set(to, value)?;
                    continue;
                }
                CONST => self.code.wide()?,
                SMALL => self.code.byte()?.into(),
                JUMP | BRANCH | AND | OR => {
                    let target = self.code.target()?;
                    let yes = op == JUMP || (self.values.pop()? != 0) == (op == OR);
                    if yes {
                        self.code.at = target;
                        if matches!(op, AND | OR) {
                            self.values.push(u64::from(op == OR))?
                        }
                    }
                    continue;
                }
                PROBE => {
                    let level = match self.code.byte()? {
                        1 => Confidence::Low,
                        2 => Confidence::Medium,
                        3 => Confidence::High,
                        _ => return Err(bad()),
                    };
                    let reason = self.code.string()?;
                    if self.values.pop()? != 0 {
                        return Ok(Some(Evidence { level, reason }));
                    }
                    continue;
                }
                FIELD => {
                    self.field(ctx)?;
                    continue;
                }
                TEXT_RESET => {
                    self.text_len = 0;
                    continue;
                }
                TEXT_APPEND => {
                    let [at, n, separator] = self.values.take()?;
                    if separator > 256 {
                        return Err(bad());
                    }
                    let split = self.text_len != 0 && separator < 256;
                    let start = self.text_len + usize::from(split);
                    if n > self.text.len() as u64 || start + n as usize > self.text.len() {
                        return Err(Fault::limit(at, "composed text exceeds 256 bytes"));
                    }
                    if split {
                        self.text[self.text_len] = separator as u8;
                    }
                    self.text_len = start + n as usize;
                    ctx.read(at, &mut self.text[start..self.text_len])?;
                    continue;
                }
                FINISH | SEGMENT => {
                    let [owner, start, len] = self.values.take()?;
                    let owner = id(owner)?;
                    if owner == 0 || owner > ctx.stats().fields {
                        return Err(bad());
                    }
                    let span = Span::bytes(start, len);
                    if op == FINISH {
                        ctx.finish(owner, span)?
                    } else {
                        ctx.segment(owner, span)?
                    }
                    continue;
                }
                LINK => {
                    let [a, b] = self.values.take()?;
                    if a == 0 || b == 0 || a.max(b) > u64::from(ctx.stats().fields) {
                        return Err(bad());
                    }
                    ctx.link(id(a)?, id(b)?, self.code.string()?)?;
                    continue;
                }
                CHECK | WARN | INFO => {
                    self.check(ctx, op)?;
                    continue;
                }
                ASSERT | BOUNDS | WITHIN => {
                    let result = if op == ASSERT {
                        self.check(ctx, op)
                    } else {
                        let limit = if op == WITHIN {
                            self.values.pop()?.min(ctx.len())
                        } else {
                            ctx.len()
                        };
                        let [at, len] = self.values.take()?;
                        self.at = at;
                        check_range(at, len, limit).map(|_| ())
                    };
                    if let Err(fault) = result {
                        let Some((frame, level, nesting)) = recovery.take() else {
                            return Err(fault);
                        };
                        if fault.kind != Category::Invalid {
                            return Err(fault);
                        }
                        ctx.diagnostic(
                            0,
                            Severity::Error,
                            fault.located(prism_core::Definition {
                                line: self.line,
                                column: 1,
                                index: self.module,
                                rule: false,
                            }),
                        )?;
                        sp = frame;
                        calls = level;
                        depth = nesting;
                        self.values.len = 0;
                        self.text_len = 0;
                        self.restore(saved, &mut sp)?;
                    }
                    continue;
                }
                PROGRESS => {
                    let [before, after] = self.values.take()?;
                    if after <= before {
                        return Err(Fault::new(
                            Category::Schema,
                            "layout.progress",
                            self.at,
                            "loop did not advance",
                        ));
                    }
                    continue;
                }
                ENTER => {
                    let start = self.code.at;
                    self.code.string()?;
                    if depth >= ctx.limits().max_depth.min(96) {
                        return Err(match self.code.static_string(start) {
                            Some(msg) => Fault::limit(self.at, msg),
                            None => Fault::new(
                                Category::Limit,
                                "layout.issue",
                                self.at,
                                "nesting limit reached",
                            ),
                        });
                    }
                    depth += 1;
                    continue;
                }
                LEAVE => {
                    depth = depth.checked_sub(1).ok_or_else(bad)?;
                    continue;
                }
                CALL | ATTEMPT => {
                    if calls >= 104 {
                        return Err(Fault::limit(self.at, "call depth exceeded"));
                    }
                    let target = self.code.target()?;
                    let save = self.code.at;
                    let n = self.code.byte()? as usize;
                    if sp + n + 1 > saved.len() {
                        return Err(Fault::limit(self.at, "saved register budget exhausted"));
                    }
                    for r in self.code.take(n)? {
                        saved[sp] = self.get(*r)?;
                        sp += 1;
                    }
                    saved[sp] = save as u64;
                    sp += 1;
                    if op == ATTEMPT {
                        if recovery.is_some() {
                            return Err(Fault::new(
                                Category::Schema,
                                "layout.attempt",
                                self.at,
                                "nested recovery boundaries are not supported",
                            ));
                        }
                        recovery = Some((sp, calls, depth));
                    }
                    calls += 1;
                    self.code.at = target;
                    continue;
                }
                RETURN => {
                    calls = calls.checked_sub(1).ok_or_else(bad)?;
                    if recovery.is_some_and(|(frame, _, _)| frame == sp) {
                        recovery = None;
                    }
                    self.restore(saved, &mut sp)?;
                    continue;
                }
                NOT => u64::from(self.values.pop()? == 0),
                INVERT => !self.values.pop()?,
                ADD..=MAX => {
                    let [a, b] = self.values.take()?;
                    binary(op, a, b).ok_or_else(|| Fault::overflow(self.at))?
                }
                BETWEEN => {
                    let [a, lo, hi] = self.values.take()?;
                    u64::from((lo..=hi).contains(&a))
                }
                ONE_OF => {
                    let n = self.code.byte()? as usize;
                    let start = self.values.len.checked_sub(n + 1).ok_or_else(bad)?;
                    let test = self.values.items[start];
                    self.values.len = start;
                    u64::from(self.values.items[start + 1..start + 1 + n].contains(&test))
                }
                BYTE => ctx.byte(self.values.pop()?)?.into(),
                PEEK => self.window.peek(ctx, self.values.pop()?)?,
                BE | NUMBER => {
                    let endian = if op == BE {
                        Endian::Big
                    } else {
                        order(self.values.pop()?)?
                    };
                    let [at, width] = self.values.take()?;
                    ctx.number(at, narrow(width)?, endian)?
                }
                SCAN => {
                    let [at, len, byte] = self.values.take()?;
                    input::scan(ctx, at, len, byte)?
                }
                SKIP | SKIP_RANGE => {
                    let has_set = op == SKIP || self.code.byte()? == 4;
                    let set = if has_set { self.values.pop()? } else { 0 };
                    let bytes = set.to_be_bytes();
                    let first = if has_set {
                        (set.leading_zeros() as usize / 8).min(7)
                    } else {
                        8
                    };
                    let list = &bytes[first..];
                    if op == SKIP {
                        let at = self.values.pop()?;
                        self.window.skip(ctx, at, |b| list.contains(&b))?
                    } else {
                        let [at, lo, hi] = self.values.take()?;
                        let range = narrow(lo)?..=narrow(hi)?;
                        self.window
                            .skip(ctx, at, |b| range.contains(&b) && !list.contains(&b))?
                    }
                }
                RADIX => {
                    let [at, n, base] = self.values.take()?;
                    self.window.radix(ctx, at, n, base)?
                }
                UTF8_WIDTH => self.window.width(ctx, self.values.pop()?)?,
                SAME => {
                    let [a, b, n] = self.values.take()?;
                    u64::from(input::same(ctx, a, b, n)?)
                }
                SUM8 => {
                    let [at, n] = self.values.take()?;
                    input::sum8(ctx, at, n)?
                }
                SUM16 => {
                    let [at, n, seed] = self.values.take()?;
                    input::reduce(ctx, at, n, seed, None)?
                }
                CRC => {
                    let [at, n, poly, seed, xor] = self.values.take()?;
                    input::reduce(ctx, at, n, seed, Some(poly))? ^ xor
                }
                FOLD => input::fold(self.values.pop()?),
                ALPHA => {
                    let byte = self.values.pop()?;
                    u64::from(u8::try_from(byte).is_ok_and(|v| v.is_ascii_alphabetic()))
                }
                _ => return Err(bad()),
            };
            self.values.push(value)?;
        }
    }

    fn restore(&mut self, saved: &[u64], sp: &mut usize) -> Result<()> {
        *sp = sp.checked_sub(1).ok_or_else(bad)?;
        self.code.at = *saved.get(*sp).ok_or_else(bad)? as usize;
        let n = self.code.byte()? as usize;
        *sp = sp.checked_sub(n).ok_or_else(bad)?;
        for (i, r) in self.code.take(n)?.iter().enumerate() {
            self.set(*r, saved[*sp + i])?;
        }
        Ok(())
    }

    fn check(&mut self, ctx: &mut Context<'_>, op: u8) -> Result<()> {
        let [owner, at, condition] = self.values.take()?;
        let field = id(owner)?;
        if field > ctx.stats().fields {
            return Err(bad());
        }
        let start = self.code.at;
        let name = self.code.string()?;
        let code = self.code.static_string(start).unwrap_or("layout.issue");
        let start = self.code.at;
        self.code.string()?;
        let msg = self
            .code
            .static_string(start)
            .unwrap_or("layout constraint failed");
        let kind = if matches!(op, WARN | INFO) {
            Category::Unsupported
        } else {
            Category::Invalid
        };
        let fault = Fault::new(kind, code, at, msg).located(prism_core::Definition {
            line: self.line,
            column: 1,
            index: self.module,
            rule: false,
        });
        match op {
            ASSERT if condition == 0 => Err(fault),
            CHECK => ctx.named_check(field, condition != 0, name, fault),
            WARN | INFO if condition != 0 => ctx.diagnostic(
                field,
                if op == WARN {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                fault,
            ),
            _ => Ok(()),
        }
    }

    fn field(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        let target = self.code.byte()?;
        let key = self.code.byte()?;
        let kind = self.code.byte()?;
        let extra = match kind {
            UINT | SIGNED | HEXSTR | CALCULATED | BITS | BOOL => self.values.pop()?,
            _ => 0,
        };
        let [at, len] = self.values.take()?;
        self.at = at;
        let (parent, name) = match key {
            KEY => (id(self.values.pop()?)?, Name::Key(self.code.string()?)),
            INDEX => {
                let [p, i] = self.values.take()?;
                (id(p)?, Name::Index(i))
            }
            TOKEN => {
                let [p, start, n] = self.values.take()?;
                check_range(start, n, ctx.len())?;
                (
                    id(p)?,
                    if n != 0 {
                        Name::Quoted(Span::bytes(start, n))
                    } else if p == 0 {
                        Name::Key("$")
                    } else {
                        Name::Index(start)
                    },
                )
            }
            _ => return Err(bad()),
        };
        let mut span = Span::bytes(at, len);
        let mut endian = None;
        let mut scratch = [0u8; 256];
        let mut label = None;
        let mut scalar = None;
        let value = match kind {
            OBJECT => Value::Object,
            ARRAY => Value::Array,
            BYTES => Value::Bytes,
            QUOTED => Value::QuotedString,
            DECIMAL => Value::NumberToken,
            BOOL => {
                scalar = Some(extra);
                Value::Bool(extra != 0)
            }
            NULL => Value::Null,
            LITERAL => Value::Text(self.code.string()?),
            COMPOSED => match core::str::from_utf8(&self.text[..self.text_len]) {
                Ok(s) => Value::Text(s),
                Err(_) => Value::Bytes,
            },
            CALCULATED => {
                scalar = Some(extra);
                Value::UInt(extra)
            }
            HEXSTR => {
                // Keep the same physical span for display and reverse lookup.
                // At most 64 bytes and 63 separators fit in the scratch buffer.
                if len > 64 || extra > 64 {
                    return Err(Fault::invalid(
                        "layout.hexstr",
                        at,
                        "hex range or group exceeds 64 bytes",
                    ));
                }
                let mut source = [0u8; 64];
                ctx.read(at, &mut source[..len as usize])?;
                let digits = b"0123456789abcdef";
                let mut pos = 0;
                for (i, &b) in source[..len as usize].iter().enumerate() {
                    if i != 0 && extra != 0 && i % extra as usize == 0 {
                        scratch[pos] = b':';
                        pos += 1;
                    }
                    scratch[pos] = digits[(b >> 4) as usize];
                    scratch[pos + 1] = digits[(b & 15) as usize];
                    pos += 2;
                }
                Value::Text(core::str::from_utf8(&scratch[..pos]).map_err(|_| bad())?)
            }
            PREVIEW | STRING => {
                let s = if len <= scratch.len() as u64 {
                    ctx.read(at, &mut scratch[..len as usize])?;
                    core::str::from_utf8(&scratch[..len as usize]).ok()
                } else {
                    None
                };
                match s {
                    Some(s) => Value::Text(s),
                    None if kind == PREVIEW => Value::Bytes,
                    None => {
                        return Err(Fault::invalid(
                            "layout.text",
                            at,
                            "expected up to 256 bytes of UTF-8",
                        ));
                    }
                }
            }
            BITS => {
                if len >= 8 || !(1..=64).contains(&extra) {
                    return Err(bad());
                }
                span = Span::bits(at, len as u8, extra as u8, false);
                let mut bytes = [0; 9];
                ctx.read(at, &mut bytes[..span.len as usize])?;
                let mut v = 0;
                for i in len..len + extra {
                    let b = bytes[(i / 8) as usize];
                    v = (v << 1) | u64::from((b >> (7 - i % 8)) & 1);
                }
                scalar = Some(v);
                if extra == 1 {
                    Value::Bool(v != 0)
                } else {
                    Value::UInt(v)
                }
            }
            UINT | SIGNED | UNSIGNED | DOTTED => {
                let e = order(extra)?;
                if kind != UNSIGNED {
                    endian = Some(e)
                }
                let n = ctx.number(at, narrow(len)?, e)?;
                if kind == DOTTED {
                    label = Some(dotted(n, len, &mut scratch)?)
                }
                scalar = Some(n);
                if kind == SIGNED {
                    // Register arithmetic stays unsigned and preserves the wire bits.
                    let shift = 64 - len * 8;
                    Value::Int(((n << shift) as i64) >> shift)
                } else {
                    Value::UInt(n)
                }
            }
            _ => return Err(bad()),
        };
        let emitted = ctx.emit(Field {
            id: 0,
            parent,
            name,
            span,
            value,
            endian,
            label,
            computed: matches!(kind, LITERAL | CALCULATED | COMPOSED),
        })?;
        self.set(LAST, emitted.into())?;
        self.set(target, scalar.unwrap_or_else(|| u64::from(emitted)))
    }
}

fn dotted(n: u64, len: u64, buf: &mut [u8; 256]) -> Result<&str> {
    let mut pos = 0;
    for (i, &b) in n.to_be_bytes()[8 - len as usize..].iter().enumerate() {
        if i != 0 {
            buf[pos] = b'.';
            pos += 1;
        }
        for unit in [100, 10, 1] {
            if b >= unit || unit == 1 {
                buf[pos] = b'0' + (b / unit) % 10;
                pos += 1
            }
        }
    }
    core::str::from_utf8(&buf[..pos]).map_err(|_| bad())
}

fn binary(op: u8, a: u64, b: u64) -> Option<u64> {
    Some(match op {
        ADD => a.checked_add(b)?,
        SUB => a.checked_sub(b)?,
        MUL => a.checked_mul(b)?,
        DIV => a.checked_div(b)?,
        MOD => a.checked_rem(b)?,
        BITAND => a & b,
        BITOR => a | b,
        XOR => a ^ b,
        SHL => a.checked_shl(u32::try_from(b).ok()?)?,
        SHR => a.checked_shr(u32::try_from(b).ok()?)?,
        EQ => u64::from(a == b),
        NE => u64::from(a != b),
        GT => u64::from(a > b),
        GE => u64::from(a >= b),
        LT => u64::from(a < b),
        LE => u64::from(a <= b),
        MIN => a.min(b),
        MAX => a.max(b),
        _ => return None,
    })
}
