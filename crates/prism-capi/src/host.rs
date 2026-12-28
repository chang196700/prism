//! In-process host sessions. No borrowed caller memory is stored in a handle.
use super::{CBounds, Slice, by_number, guard};
use prism::{
    Encoding, FileSource, Limits, Memory, Projection, Reader, Report, Source, schema::Expansion,
};
use std::ptr;

enum Input {
    File(FileSource),
    Buffer(Vec<u8>),
}
impl Source for Input {
    fn len(&self) -> u64 {
        match self {
            Self::File(f) => f.len(),
            Self::Buffer(b) => b.len() as u64,
        }
    }
    fn read_at(&self, at: u64, dst: &mut [u8]) -> prism::Result<()> {
        match self {
            Self::File(f) => f.read_at(at, dst),
            Self::Buffer(b) => Memory(b).read_at(at, dst),
        }
    }
    fn borrow(&self, at: u64, n: usize) -> Option<&[u8]> {
        match self {
            Self::File(_) => None,
            Self::Buffer(bytes) => bytes.get(usize::try_from(at).ok()?..)?.get(..n),
        }
    }
    fn verify(&self) -> prism::Result<()> {
        if let Self::File(f) = self {
            f.verify()
        } else {
            Ok(())
        }
    }
}

const SCHEMA: u32 = 7;
type Status = std::result::Result<i32, i32>;
pub struct Handle {
    limits: Limits,
    reader: Option<Reader>,
    input: Option<Input>,
    format: u32,
    report: Option<Report>,
    output: Vec<u8>,
    error: String,
}
impl Handle {
    fn clear_input(&mut self) {
        self.input = None;
        self.report = None;
        self.format = 0;
    }
    fn inspect(&mut self, format: u32, input: Input) -> Status {
        self.input = Some(input);
        self.format = format;
        self.analyze()
    }
    fn analyze(&mut self) -> Status {
        let input = self.input.as_ref().ok_or(2)?;
        let report = match self.format {
            0 => prism::inspect(input, None, self.limits),
            SCHEMA => self.reader.as_ref().ok_or(7)?.analyze(input, self.limits),
            id => prism::inspect(input, Some(by_number(id).ok_or(5)?.id), self.limits),
        };
        let code = i32::from(report.exit_code);
        if code != 0
            && let Some(last) = report.diagnostics.last()
        {
            self.error = format!("{} @ {}: {}", last.code, last.offset, last.message);
        }
        self.report = Some(report);
        Ok(code)
    }
    fn write(&mut self, out: *mut Slice, encoding: Encoding, query: Query<'_>) -> Status {
        if out.is_null() || !out.is_aligned() {
            return Err(2);
        }
        if let Query::Path(path) = query
            && self.format == SCHEMA
        {
            let have = self
                .report
                .as_ref()
                .is_some_and(|r| r.data.get(path).iter().any(|f| f.kind != "lazy"));
            if !have {
                self.input
                    .as_ref()
                    .ok_or(2)?
                    .verify()
                    .map_err(|e| e.kind as i32)?;
                self.reader.as_mut().ok_or(7)?.expand(path);
                let code = self.analyze()?;
                if code != 0 {
                    return Err(code);
                }
            }
        }
        let r = self.report.as_ref().ok_or(2)?;
        let view = match query {
            Query::All => Projection::Full,
            Query::Path(p) => Projection::Selected(r.data.get(p)),
            Query::Offset(off, bit) => Projection::Selected(r.data.locate(off, bit)),
        };
        if matches!(&view,Projection::Selected(v) if v.is_empty()) {
            self.error = "query.missing".into();
            return Err(3);
        }
        r.export(&mut self.output, encoding, view, None, true)
            .map_err(|_| 8)?;
        // SAFETY: outer API checks alignment and requires writable storage.
        unsafe { out.write(Slice::from(&self.output)) };
        Ok(0)
    }
}
#[derive(Clone, Copy)]
enum Query<'a> {
    All,
    Path(&'a str),
    Offset(u64, Option<u8>),
}
/// # Safety
/// The optional bounds record must be initialized and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_new(limits: *const CBounds) -> *mut Handle {
    // SAFETY: record borrowed for this call only.
    let Ok(limits) = (unsafe { CBounds::from_ptr(limits) }) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(Handle {
        limits,
        reader: None,
        input: None,
        format: 0,
        report: None,
        output: vec![],
        error: String::new(),
    }))
}
/// # Safety
/// handle is null or a unique live pointer from prism_v1_session_new, used exactly once here.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_free(handle: *mut Handle) {
    if !handle.is_null() {
        // SAFETY: this call takes back exclusive ownership.
        drop(unsafe { Box::from_raw(handle) })
    }
}
unsafe fn change(handle: *mut Handle, f: impl FnOnce(&mut Handle) -> Status) -> i32 {
    guard(|| {
        if handle.is_null() || !handle.is_aligned() {
            return 2;
        }
        // SAFETY: every mutating API requires an exclusively borrowed handle.
        let h = unsafe { &mut *handle };
        h.output.clear();
        h.error.clear();
        match f(h) {
            Ok(code) => code,
            Err(code) => {
                if h.error.is_empty() {
                    h.error = format!("session operation failed ({code})")
                }
                code
            }
        }
    })
}
/// # Safety
/// Use an exclusive live session and valid non-aliasing UTF-8 paths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_schema(
    handle: *mut Handle,
    path: Slice,
    rules: Slice,
    expand: u32,
) -> i32 {
    // SAFETY: paths are valid for this entire exclusive call.
    unsafe {
        change(handle, |h| {
            if expand > 1 {
                return Err(2);
            }
            let path = path.text()?;
            let rules = rules.text()?;
            let mut schema = prism::load_schema(path)
                .and_then(|s| {
                    if rules.is_empty() {
                        Ok(s)
                    } else {
                        s.with_rules(rules)
                    }
                })
                .map_err(|e| {
                    h.error = e.to_string();
                    7
                })?;
            if expand == 1 {
                schema.set_expansion(Expansion::All)
            }
            h.clear_input();
            h.reader = Some(Reader::Schema(Box::new(schema)));
            Ok(0)
        })
    }
}
/// # Safety
/// Use an exclusive live session and a readable byte slice that does not alias the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_bytes(
    handle: *mut Handle,
    format: u32,
    input: Slice,
) -> i32 {
    // SAFETY: the caller retains the input for the duration of the copy.
    unsafe {
        change(handle, |h| {
            h.clear_input();
            if input.len as u64 > h.limits.max_read {
                return Err(6);
            }
            let mut bytes = Vec::new();
            let slice = input.bytes()?;
            bytes.try_reserve_exact(slice.len()).map_err(|_| 6)?;
            bytes.extend_from_slice(slice);
            h.inspect(format, Input::Buffer(bytes))
        })
    }
}
/// # Safety
/// Use an exclusive live session and a non-aliasing UTF-8 path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_file(
    handle: *mut Handle,
    format: u32,
    path: Slice,
) -> i32 {
    // SAFETY: path is borrowed for the duration of this call.
    unsafe {
        change(handle, |h| {
            h.clear_input();
            let file = FileSource::open(path.text()?).map_err(|e| {
                h.error = e.to_string();
                e.kind as i32
            })?;
            h.inspect(format, Input::File(file))
        })
    }
}
/// # Safety
/// Pass a live session with no concurrent mutation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_validate(handle: *const Handle) -> i32 {
    if handle.is_null() || !handle.is_aligned() {
        return 2;
    }
    // SAFETY: immutable access to a live handle.
    unsafe { &*handle }
        .report
        .as_ref()
        .map_or(2, |r| r.validation_exit() as i32)
}
/// # Safety
/// Use an exclusive live session and writable, non-aliasing output record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_report(
    handle: *mut Handle,
    ndjson: u32,
    out: *mut Slice,
) -> i32 {
    // SAFETY: change enforces exclusive access and write checks the output record.
    unsafe {
        change(handle, |h| {
            let encoding = match ndjson {
                0 => Encoding::Json,
                1 => Encoding::Ndjson,
                _ => return Err(2),
            };
            h.write(out, encoding, Query::All)
        })
    }
}
/// # Safety
/// Use an exclusive live session, UTF-8 field path and writable output. No aliasing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_get(
    handle: *mut Handle,
    path: Slice,
    out: *mut Slice,
) -> i32 {
    // SAFETY: borrow path during the call and return a session-owned output slice.
    unsafe {
        change(handle, |h| {
            h.write(out, Encoding::Json, Query::Path(path.text()?))
        })
    }
}
/// # Safety
/// Use an exclusive live session and a writable output record. No aliasing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_locate(
    handle: *mut Handle,
    at: u64,
    bit: i32,
    out: *mut Slice,
) -> i32 {
    // SAFETY: output record remains writable during the call.
    unsafe {
        change(handle, |h| {
            let bit = match bit {
                -1 => None,
                0..=7 => Some(bit as u8),
                _ => return Err(2),
            };
            h.write(out, Encoding::Json, Query::Offset(at, bit))
        })
    }
}
/// # Safety
/// Pass a live session with no concurrent mutation and writable non-aliasing output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prism_v1_session_error(handle: *const Handle, out: *mut Slice) -> i32 {
    if handle.is_null() || !handle.is_aligned() || out.is_null() || !out.is_aligned() {
        return 2;
    }
    // SAFETY: access is immutable and the output is a distinct writable record.
    unsafe { out.write(Slice::from((*handle).error.as_bytes())) };
    0
}
