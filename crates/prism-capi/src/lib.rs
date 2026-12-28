//! Versioned C boundary. The core and all format crates forbid unsafe code.
//! See include/prism.h for the v1 memory ownership and event conventions.
#![cfg_attr(not(any(feature = "host", test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(feature = "host")]
mod host;
use core::ffi::c_void;
use prism_core::{
    Category, Confidence, Context, Endian, Event, Fault, Limits, Memory, Name, Parser, Result,
    Severity, Sink, Span, Value,
};

#[cfg(not(any(feature = "host", test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    platform_abort()
}

// Linux's precompiled libcore can retain a DWARF personality reference even
// in a standalone panic=abort archive. This C-only build owns its panic
// runtime. No unwinder is linked and no exception may cross the C boundary.
#[cfg(all(not(any(feature = "host", test)), target_os = "linux", panic = "abort"))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() -> ! {
    platform_abort()
}

#[cfg(not(any(feature = "host", test)))]
fn platform_abort() -> ! {
    #[cfg_attr(target_vendor = "apple", link(name = "System"))]
    #[cfg_attr(all(unix, not(target_vendor = "apple")), link(name = "c"))]
    #[cfg_attr(windows, link(name = "msvcrt"))]
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: the final C program supplies its platform's non-returning abort routine.
    unsafe { abort() }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Slice {
    pub ptr: *const u8,
    pub len: usize,
}
impl Slice {
    fn from(bytes: &[u8]) -> Self {
        Self {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }
    unsafe fn bytes<'a>(self) -> core::result::Result<&'a [u8], i32> {
        if self.len == 0 {
            return Ok(&[]);
        }
        if self.ptr.is_null() || self.len > isize::MAX as usize {
            return Err(2);
        }
        // SAFETY: the caller guarantees a live, contiguous, immutable input.
        Ok(unsafe { core::slice::from_raw_parts(self.ptr, self.len) })
    }
    #[cfg(feature = "host")]
    unsafe fn text<'a>(self) -> core::result::Result<&'a str, i32> {
        // SAFETY: same borrowed input as bytes.
        core::str::from_utf8(unsafe { self.bytes()? }).map_err(|_| 2)
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CBounds {
    max_fields: u32,
    max_depth: u32,
    max_diagnostics: u32,
    max_steps: u64,
    max_read: u64,
    max_text: usize,
    max_decoded: usize,
}
impl CBounds {
    unsafe fn from_ptr(ptr: *const Self) -> core::result::Result<Limits, i32> {
        if ptr.is_null() {
            return Ok(Limits::default());
        }
        if !ptr.is_aligned() {
            return Err(2);
        }
        // SAFETY: non-null limits must point to an initialized v1 record.
        let c = unsafe { *ptr };
        Ok(Limits {
            max_fields: c.max_fields,
            max_depth: c.max_depth.try_into().map_err(|_| 2)?,
            max_diagnostics: c.max_diagnostics,
            max_steps: c.max_steps,
            max_read: c.max_read,
            max_text: c.max_text,
            max_decoded: c.max_decoded,
        })
    }
}
#[repr(C)]
#[derive(Default)]
pub struct CEvent {
    tag: u32,
    id: u32,
    parent: u32,
    kind: u32,
    flags: u32,
    bit: u32,
    width: u32,
    offset: u64,
    length: u64,
    index: u64,
    u: u64,
    i: i64,
    f: f64,
    name: Slice,
    text: Slice,
    label: Slice,
}
impl CEvent {
    fn span(&mut self, s: Span) {
        self.offset = s.offset;
        self.length = s.len;
        self.bit = s.bit as u32;
        self.width = s.width as u32;
        self.flags |= u32::from(s.lsb) | (u32::from(s.approximate) << 1);
    }
}
pub type Callback = unsafe extern "C" fn(*mut c_void, *const CEvent) -> i32;
struct Target<'a> {
    callback: Option<Callback>,
    user: *mut c_void,
    bytes: &'a [u8],
}
impl Target<'_> {
    fn send(&self, item: &CEvent) -> Result<()> {
        if let Some(callback) = self.callback {
            // SAFETY: the registered synchronous callback and opaque data are valid
            // for the enclosing call. All slices borrow live data through this return.
            if unsafe { callback(self.user, item) } != 0 {
                return Err(Fault::cancelled(item.offset));
            }
        }
        Ok(())
    }
    fn raw(&self, span: Span) -> Slice {
        self.bytes
            .get(span.offset as usize..span.end() as usize)
            .map(Slice::from)
            .unwrap_or_default()
    }
    fn fail(&mut self, f: Fault) -> i32 {
        if f.kind != Category::Cancelled {
            let _ = self.event(Event::Diagnostic {
                field: 0,
                severity: Severity::Error,
                fault: f,
            });
        }
        f.kind as i32
    }
}
impl Sink for Target<'_> {
    fn event(&mut self, event: Event<'_>) -> Result<()> {
        if self.callback.is_none() {
            return Ok(());
        }
        let mut out = CEvent::default();
        match event {
            Event::Field(f) => {
                out.tag = 1;
                out.id = f.id;
                out.parent = f.parent;
                out.span(f.span);
                if f.computed {
                    out.flags |= 4
                }
                out.flags |= match f.endian {
                    Some(Endian::Little) => 8,
                    Some(Endian::Big) => 16,
                    None => 0,
                };
                if let Some(label) = f.label {
                    out.label = Slice::from(label.as_bytes())
                }
                match f.name {
                    Name::Key(k) => out.name = Slice::from(k.as_bytes()),
                    Name::Index(i) => {
                        out.index = i;
                        out.flags |= 32;
                    }
                    Name::Quoted(s) => {
                        out.name = self.raw(s);
                        out.index = s.offset;
                        out.flags |= 64;
                    }
                }
                out.kind = match f.value {
                    Value::Object => 1,
                    Value::Array => 2,
                    Value::UInt(v) => {
                        out.u = v;
                        3
                    }
                    Value::Int(v) => {
                        out.i = v;
                        4
                    }
                    Value::Float(v) => {
                        out.f = v;
                        5
                    }
                    Value::Bool(v) => {
                        out.u = u64::from(v);
                        6
                    }
                    Value::Null => 7,
                    Value::Text(t) => {
                        out.text = Slice::from(t.as_bytes());
                        8
                    }
                    Value::Bytes => 9,
                    Value::BytePrefix(len) => {
                        out.u = len;
                        out.flags |= 128;
                        9
                    }
                    Value::QuotedString => {
                        out.text = self.raw(f.span);
                        10
                    }
                    Value::NumberToken => {
                        out.text = self.raw(f.span);
                        11
                    }
                    Value::Lazy => 12,
                    Value::Reference(i) => {
                        out.u = i as u64;
                        13
                    }
                };
            }
            Event::Finish { id, span } => {
                out.tag = 2;
                out.id = id;
                out.span(span)
            }
            Event::Segment { id, span } => {
                out.tag = 3;
                out.id = id;
                out.span(span)
            }
            Event::Link { from, to, relation } => {
                out.tag = 4;
                out.id = from;
                out.parent = to;
                out.name = Slice::from(relation.as_bytes())
            }
            Event::Diagnostic {
                field,
                severity,
                fault,
            } => {
                out.tag = 5;
                out.id = field;
                out.kind = severity as u32;
                out.u = fault.kind as u64;
                out.offset = fault.at;
                out.name = Slice::from(fault.code.as_bytes());
                out.text = Slice::from(fault.message.as_bytes());
            }
            Event::Check {
                field,
                name,
                passed,
                ..
            } => {
                out.tag = 6;
                out.id = field;
                out.u = u64::from(passed);
                out.name = Slice::from(name.as_bytes())
            }
            Event::Decoded {
                owner,
                transform,
                bytes,
            } => {
                out.tag = 8;
                out.id = owner;
                out.name = Slice::from(transform.as_bytes());
                out.text = Slice::from(bytes)
            }
            Event::Mapping { id, owner, span } => {
                out.tag = 9;
                out.id = id;
                out.parent = owner;
                out.span(span)
            }
        }
        self.send(&out)
    }
}
use prism_formats::by_number;
fn choose(
    target: &mut Target<'_>,
    format: u32,
    limits: Limits,
) -> Result<&'static prism_formats::Descriptor> {
    let unsupported = |code, msg| Fault::new(Category::Unsupported, code, 0, msg);
    if format != 0 {
        return by_number(format)
            .ok_or_else(|| unsupported("format.unsupported", "format not compiled in"));
    }
    let len = target.bytes.len();
    let n = (len as u64).min(limits.max_read).min(4096) as usize;
    let mut picked = None;
    let mut count = 0;
    for p in prism_formats::EMBEDDED {
        if !p.capabilities().probe {
            continue;
        }
        let Some(number) = p.number else { continue };
        if n == 0 && len > 0 {
            return Err(Fault::limit(0, "probe budget exhausted"));
        }
        if let Some(ev) = p.probe(&target.bytes[..n], len as u64) {
            target.send(&CEvent {
                tag: 7,
                u: u64::from(number),
                name: Slice::from(p.id().as_bytes()),
                kind: match ev.level {
                    Confidence::Low => 1,
                    Confidence::Medium => 2,
                    Confidence::High => 3,
                },
                length: n as u64,
                text: Slice::from(ev.reason.as_bytes()),
                ..Default::default()
            })?;
            count += 1;
            picked = Some(p);
        }
    }
    if count > 1 {
        return Err(unsupported(
            "format.ambiguous",
            "select a format explicitly",
        ));
    }
    picked.ok_or_else(|| unsupported("format.unknown", "no format detected"))
}
#[unsafe(no_mangle)]
pub extern "C" fn prism_abi_version() -> u32 {
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn prism_v1_formats() -> u32 {
    prism_formats::EMBEDDED
        .iter()
        .filter_map(|p| p.number)
        .fold(0, |bits, number| bits | (1 << number))
}
/// # Safety
/// A non-null out must point to an aligned, writable CBounds record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_default_limits(out: *mut CBounds) -> i32 {
    if out.is_null() || !out.is_aligned() {
        return 2;
    }
    let d = Limits::default();
    // SAFETY: the caller provides storage for one record.
    unsafe {
        out.write(CBounds {
            max_fields: d.max_fields,
            max_depth: d.max_depth as u32,
            max_diagnostics: d.max_diagnostics,
            max_steps: d.max_steps,
            max_read: d.max_read,
            max_text: d.max_text,
            max_decoded: d.max_decoded,
        })
    };
    0
}
fn guard(f: impl FnOnce() -> i32) -> i32 {
    #[cfg(feature = "host")]
    {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(1)
    }
    #[cfg(not(feature = "host"))]
    {
        f()
    }
}
/// # Safety
/// Input and optional limits remain valid for the call. The callback must
/// accept borrowed events synchronously, and must not unwind or retain them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_parse(
    format: u32,
    input: Slice,
    limits: *const CBounds,
    callback: Option<Callback>,
    user: *mut c_void,
) -> i32 {
    guard(|| {
        // SAFETY: these are borrowed only inside the enclosing call.
        let Ok(bytes) = (unsafe { input.bytes() }) else {
            return 2;
        };
        let Ok(limits) = (unsafe { CBounds::from_ptr(limits) }) else {
            return 2;
        };
        let mut target = Target {
            callback,
            user,
            bytes,
        };
        let parser = match choose(&mut target, format, limits) {
            Ok(p) => p,
            Err(e) => return target.fail(e),
        };
        let source = Memory(bytes);
        let mut ctx = Context::new(&source, &mut target, limits);
        match parser.parse(&mut ctx) {
            Err(e) => target.fail(e),
            Ok(()) if ctx.stats().errors > 0 => 3,
            Ok(()) => 0,
        }
    })
}
