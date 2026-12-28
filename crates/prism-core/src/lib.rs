//! Allocation-free static inspection contracts. All offsets are in the original input.
#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

pub type Result<T> = core::result::Result<T, Fault>;
pub type Id = u32;
/// Parent of top-level fields, never assigned to a field.
pub const ROOT: Id = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Category {
    Invalid = 3,
    Input = 4,
    Unsupported = 5,
    Limit = 6,
    Schema = 7,
    Cancelled = 9,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Definition {
    /// Zero-based index in the schema manifest's modules or rules.
    pub index: u32,
    pub rule: bool,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fault {
    pub definition: Option<Definition>,
    pub kind: Category,
    pub code: &'static str,
    pub at: u64,
    pub message: &'static str,
}

impl Fault {
    pub const fn new(kind: Category, code: &'static str, at: u64, message: &'static str) -> Self {
        Self {
            definition: None,
            kind,
            code,
            at,
            message,
        }
    }
    pub const fn located(mut self, definition: Definition) -> Self {
        if self.definition.is_none() {
            self.definition = Some(definition);
        }
        self
    }
    pub const fn invalid(code: &'static str, at: u64, message: &'static str) -> Self {
        Self::new(Category::Invalid, code, at, message)
    }
    pub const fn truncated(at: u64) -> Self {
        Self::invalid("input.truncated", at, "unexpected end of input")
    }
    pub const fn limit(at: u64, message: &'static str) -> Self {
        Self::new(Category::Limit, "limit.exceeded", at, message)
    }
    pub const fn overflow(at: u64) -> Self {
        Self::invalid(
            "input.overflow",
            at,
            "offset, length or arithmetic overflow",
        )
    }
    pub const fn cancelled(at: u64) -> Self {
        Self::new(
            Category::Cancelled,
            "task.cancelled",
            at,
            "inspection cancelled",
        )
    }
}
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} @ 0x{:x}: {}", self.code, self.at, self.message)
    }
}
impl core::error::Error for Fault {}

/// Immutable random access. A successful read must fill all of dst.
/// Readers may supply the data in any internal chunk size.
pub trait Source {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&self, at: u64, dst: &mut [u8]) -> Result<()>;
    fn checkpoint(&self, _stats: &Stats, _at: u64) -> Result<()> {
        Ok(())
    }
    /// Optional end-of-operation consistency check.
    fn verify(&self) -> Result<()> {
        Ok(())
    }
    fn borrow(&self, _at: u64, _len: usize) -> Option<&[u8]> {
        None
    }
}

#[derive(Clone, Copy)]
pub struct Memory<'a>(pub &'a [u8]);

impl Source for Memory<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, at: u64, dst: &mut [u8]) -> Result<()> {
        dst.copy_from_slice(
            self.borrow(at, dst.len())
                .ok_or_else(|| Fault::truncated(self.len()))?,
        );
        Ok(())
    }
    fn borrow(&self, at: u64, len: usize) -> Option<&[u8]> {
        self.0.get(usize::try_from(at).ok()?..)?.get(..len)
    }
}

pub fn check_range(at: u64, len: u64, end: u64) -> Result<u64> {
    let stop = at.checked_add(len).ok_or_else(|| Fault::overflow(at))?;
    if stop > end {
        Err(Fault::truncated(end))
    } else {
        Ok(stop)
    }
}

/// Half-open byte interval. A nonzero width selects bits from the first byte.
/// Bit offset zero means the first bit in the specified order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub offset: u64,
    pub len: u64,
    pub bit: u8,
    pub width: u8,
    pub lsb: bool,
    pub approximate: bool,
}
impl Span {
    pub const fn bytes(offset: u64, len: u64) -> Self {
        Self {
            offset,
            len,
            bit: 0,
            width: 0,
            lsb: false,
            approximate: false,
        }
    }
    pub const fn bits(offset: u64, bit: u8, width: u8, lsb: bool) -> Self {
        Self {
            offset,
            len: (bit as u64 + width as u64).div_ceil(8),
            bit,
            width,
            lsb,
            approximate: false,
        }
    }
    pub const fn end(self) -> u64 {
        self.offset.saturating_add(self.len)
    }
    pub const fn coarse(mut self) -> Self {
        self.approximate = true;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}
impl Endian {
    pub fn decode(self, bytes: &[u8]) -> u64 {
        match self {
            Self::Big => bytes.iter().fold(0, |a, b| (a << 8) | *b as u64),
            Self::Little => bytes.iter().rev().fold(0, |a, b| (a << 8) | *b as u64),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Name<'a> {
    Key(&'a str),
    Index(u64),
    /// A key stored as a quoted string with backslash escapes, including delimiters.
    Quoted(Span),
}
impl<'a> From<&'a str> for Name<'a> {
    fn from(s: &'a str) -> Self {
        Self::Key(s)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Value<'a> {
    Object,
    Array,
    UInt(u64),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
    Text(&'a str),
    Bytes,
    /// The value occupies a prefix of the stored bytes. The rest (a terminator
    /// and optional padding) belongs to the field's physical extent.
    BytePrefix(u64),
    QuotedString,
    NumberToken,
    /// The engine can load this instance explicitly.
    Lazy,
    Reference(Id),
}
impl Value<'_> {
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Object => "struct",
            Self::Array => "array",
            Self::UInt(_) => "uint",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Bool(_) => "bool",
            Self::Null => "null",
            Self::Text(_) | Self::QuotedString => "string",
            Self::Bytes | Self::BytePrefix(_) => "bytes",
            Self::NumberToken => "number",
            Self::Lazy => "lazy",
            Self::Reference(_) => "reference",
        }
    }
}

/// Field values, names and labels are borrowed for the duration of the callback only.
#[derive(Clone, Copy, Debug)]
pub struct Field<'a> {
    pub id: Id,
    pub parent: Id,
    pub name: Name<'a>,
    pub span: Span,
    pub value: Value<'a>,
    pub endian: Option<Endian>,
    pub label: Option<&'a str>,
    pub computed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Severity {
    Info = 0,
    Warning = 1,
    Error = 2,
}
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    Field(Field<'a>),
    /// Final size of an initially open container.
    Finish {
        id: Id,
        span: Span,
    },
    /// Another source segment for an existing field.
    Segment {
        id: Id,
        span: Span,
    },
    /// A new logical byte space, owned by one field. The consumer decides whether to retain it.
    Decoded {
        owner: Id,
        transform: &'static str,
        bytes: &'a [u8],
    },
    /// Exact location inside a derived byte space. Its raw span is only an envelope.
    Mapping {
        id: Id,
        owner: Id,
        span: Span,
    },
    Link {
        from: Id,
        to: Id,
        relation: &'a str,
    },
    Diagnostic {
        field: Id,
        severity: Severity,
        fault: Fault,
    },
    Check {
        field: Id,
        name: &'a str,
        passed: bool,
        /// Index in the schema manifest for a user-defined rule.
        rule_index: Option<u32>,
    },
}
pub trait Sink {
    fn event(&mut self, ev: Event<'_>) -> Result<()>;
}
impl<F> Sink for F
where
    F: FnMut(Event<'_>) -> Result<()>,
{
    fn event(&mut self, ev: Event<'_>) -> Result<()> {
        self(ev)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_fields: u32,
    pub max_depth: u16,
    pub max_diagnostics: u32,
    pub max_steps: u64,
    pub max_read: u64,
    pub max_text: usize,
    pub max_decoded: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_fields: 100_000,
            max_depth: 48,
            max_diagnostics: 256,
            max_steps: 64_000_000,
            max_read: 1 << 30,
            max_text: 16 << 20,
            max_decoded: 32 << 20,
        }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub fields: u32,
    pub steps: u64,
    pub read: u64,
    pub diagnostics: u32,
    pub errors: u32,
    pub checks: u32,
}
pub struct Context<'a> {
    src: &'a dyn Source,
    sink: &'a mut dyn Sink,
    limits: Limits,
    stats: Stats,
}
impl<'a> Context<'a> {
    pub fn new(src: &'a dyn Source, sink: &'a mut dyn Sink, limits: Limits) -> Self {
        Self {
            src,
            sink,
            limits,
            stats: Stats::default(),
        }
    }
    pub fn limits(&self) -> Limits {
        self.limits
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn len(&self) -> u64 {
        self.src.len()
    }
    pub fn is_empty(&self) -> bool {
        self.src.is_empty()
    }
    pub fn source(&self) -> &'a dyn Source {
        self.src
    }
    pub fn step(&mut self, at: u64) -> Result<()> {
        if self.stats.steps & 127 == 0 {
            self.src.checkpoint(&self.stats, at)?;
        }
        if self.stats.steps >= self.limits.max_steps {
            return Err(Fault::limit(at, "work limit reached"));
        }
        self.stats.steps += 1;
        Ok(())
    }
    pub fn account(&mut self, at: u64, n: u64) -> Result<()> {
        self.step(at)?;
        if n > self.limits.max_read.saturating_sub(self.stats.read) {
            return Err(Fault::limit(at, "read budget exhausted"));
        }
        self.stats.read += n;
        Ok(())
    }
    pub fn read(&mut self, at: u64, dst: &mut [u8]) -> Result<()> {
        check_range(at, dst.len() as u64, self.len())?;
        self.account(at, dst.len() as u64)?;
        self.src.read_at(at, dst)
    }
    pub fn bytes<const N: usize>(&mut self, at: u64) -> Result<[u8; N]> {
        let mut v = [0; N];
        self.read(at, &mut v)?;
        Ok(v)
    }
    pub fn byte(&mut self, at: u64) -> Result<u8> {
        Ok(self.bytes::<1>(at)?[0])
    }
    pub fn number(&mut self, at: u64, n: u8, order: Endian) -> Result<u64> {
        if !(1..=8).contains(&n) {
            return Err(Fault::invalid("field.width", at, "bad integer width"));
        }
        let mut a = [0; 8];
        let b = &mut a[..n as usize];
        self.read(at, b)?;
        Ok(order.decode(b))
    }
    pub fn emit(&mut self, mut f: Field<'_>) -> Result<Id> {
        let at = f.span.offset;
        self.step(at)?;
        if self.stats.fields >= self.limits.max_fields {
            return Err(Fault::limit(at, "field limit reached"));
        }
        if f.parent > self.stats.fields {
            return Err(Fault::invalid("field.parent", at, "unknown parent"));
        }
        check_range(at, f.span.len, self.len())?;
        self.stats.fields += 1;
        f.id = self.stats.fields;
        self.sink.event(Event::Field(f))?;
        Ok(f.id)
    }
    pub fn field<'n>(
        &mut self,
        parent: Id,
        name: impl Into<Name<'n>>,
        span: Span,
        value: Value<'_>,
    ) -> Result<Id> {
        self.emit(Field {
            id: 0,
            parent,
            name: name.into(),
            span,
            value,
            endian: None,
            label: None,
            computed: false,
        })
    }
    pub fn uint(&mut self, parent: Id, name: &str, at: u64, n: u8, order: Endian) -> Result<u64> {
        let v = self.number(at, n, order)?;
        self.emit(Field {
            id: 0,
            parent,
            name: name.into(),
            span: Span::bytes(at, n as u64),
            value: Value::UInt(v),
            endian: Some(order),
            label: None,
            computed: false,
        })?;
        Ok(v)
    }
    pub fn finish(&mut self, id: Id, span: Span) -> Result<()> {
        check_range(span.offset, span.len, self.len())?;
        self.step(span.offset)?;
        self.sink.event(Event::Finish { id, span })
    }
    pub fn segment(&mut self, id: Id, span: Span) -> Result<()> {
        check_range(span.offset, span.len, self.len())?;
        self.step(span.offset)?;
        self.sink.event(Event::Segment { id, span })
    }
    pub fn decoded(&mut self, owner: Id, transform: &'static str, bytes: &[u8]) -> Result<()> {
        self.step(0)?;
        self.sink.event(Event::Decoded {
            owner,
            transform,
            bytes,
        })
    }
    pub fn mapping(&mut self, id: Id, owner: Id, span: Span) -> Result<()> {
        self.step(span.offset)?;
        self.sink.event(Event::Mapping { id, owner, span })
    }
    pub fn link(&mut self, from: Id, to: Id, relation: &str) -> Result<()> {
        self.step(0)?;
        self.sink.event(Event::Link { from, to, relation })
    }
    pub fn diagnostic(&mut self, field: Id, severity: Severity, fault: Fault) -> Result<()> {
        self.step(fault.at)?;
        if self.stats.diagnostics >= self.limits.max_diagnostics {
            return Err(Fault::limit(fault.at, "diagnostic limit reached"));
        }
        self.stats.diagnostics += 1;
        self.stats.errors += u32::from(severity == Severity::Error);
        self.sink.event(Event::Diagnostic {
            field,
            severity,
            fault,
        })
    }
    pub fn check(&mut self, field: Id, passed: bool, fault: Fault) -> Result<()> {
        self.named_check(field, passed, fault.code, fault)
    }
    pub fn named_check(&mut self, field: Id, passed: bool, name: &str, fault: Fault) -> Result<()> {
        self.step(fault.at)?;
        self.stats.checks = self.stats.checks.saturating_add(1);
        self.sink.event(Event::Check {
            field,
            name,
            passed,
            rule_index: fault.definition.filter(|loc| loc.rule).map(|loc| loc.index),
        })?;
        if !passed {
            self.diagnostic(field, Severity::Error, fault)?
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Confidence {
    Low,
    Medium,
    High,
}
#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    pub level: Confidence,
    pub reason: &'a str,
}

/// Independent static operations. Validation can still require context.
#[derive(Clone, Copy, Default, Debug)]
pub struct Capabilities {
    pub probe: bool,
    pub validate: bool,
    pub allocation_free: bool,
}
/// The registry passes only a bounded prefix and the known total size to probes.
pub trait Parser {
    fn id(&self) -> &str;
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }
    fn probe(&self, _prefix: &[u8], _size: u64) -> Option<Evidence<'_>> {
        None
    }
    /// Resolve text owned by a dynamically loaded description. Static tables
    /// can use their read-only strings directly in a Fault.
    fn diagnostic_text(&self, _fault: &Fault) -> Option<(&str, &str)> {
        None
    }
    /// Return a fatal fault on an incomplete read. Non-fatal checks use Context::check.
    fn parse(&self, ctx: &mut Context<'_>) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        assert!(check_range(u64::MAX, 1, u64::MAX).is_err());
        assert_eq!(Span::bits(7, 6, 4, false).end(), 9);
        assert_eq!(Memory(b"abc").borrow(1, 2), Some(b"bc".as_slice()));
        assert_eq!(Memory(b"abc").borrow(u64::MAX, 1), None);
    }
}
