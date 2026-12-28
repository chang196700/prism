//! Host-side projections. No built-in formats, schema language or UI dependencies.
#![forbid(unsafe_code)]

mod diff;
mod export;
pub use diff::*;
pub use export::*;
mod detect;
mod progress;
pub use progress::Progress;
mod mapping;
mod model;
mod source;
pub use detect::*;
pub use model::*;
pub use source::FileSource;

use prism_core::{
    Category, Context, Endian, Event, Fault, Field, Id, Limits, Name, Parser, Result, Sink, Source,
    Span, Value,
};
use serde_json::Value as Json;

struct Collector<'a> {
    parser: &'a dyn Parser,
    input: &'a dyn Source,
    data: Inspection,
    errors: Vec<Diagnostic>,
    limits: Limits,
    extra_events: usize,
    decoded_bytes: usize,
}
fn diagnostic(
    parser: &dyn Parser,
    id: Id,
    severity: prism_core::Severity,
    fault: Fault,
) -> Diagnostic {
    let mut d = Diagnostic::new(id, severity, fault);
    if let Some((code, message)) = parser.diagnostic_text(&fault) {
        d.code = code.into();
        d.message = message.into();
    }
    d
}
fn bad_id() -> Fault {
    Fault::invalid("field.id", 0, "event refers to a missing field")
}

impl Collector<'_> {
    fn charge(&mut self, n: usize, at: u64) -> Result<()> {
        if n > self
            .limits
            .max_text
            .saturating_sub(self.data.usage.text_bytes)
        {
            return Err(Fault::limit(at, "text and path budget exhausted"));
        }
        self.data.usage.text_bytes += n;
        Ok(())
    }
    fn token(&mut self, s: Span, string: bool) -> Result<String> {
        let n = usize::try_from(s.len).map_err(|_| Fault::limit(s.offset, "token too large"))?;
        self.charge(n, s.offset)?;
        let mut buf;
        let bytes = if let Some(b) = self.input.borrow(s.offset, n) {
            b
        } else {
            buf = vec![0; n];
            self.input.read_at(s.offset, &mut buf)?;
            &buf
        };
        let bad = Fault::invalid("field.token", s.offset, "invalid source token");
        if string {
            serde_json::from_slice(bytes).map_err(|_| bad)
        } else {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| bad)
        }
    }
    fn add(&mut self, f: Field<'_>) -> Result<()> {
        let at = f.span.offset;
        let (name, key_span) = match f.name {
            Name::Key(s) => {
                self.charge(s.len(), at)?;
                (s.to_owned(), None)
            }
            Name::Index(i) => (format!("[{i}]"), None),
            Name::Quoted(s) => (self.token(s, true)?, Some(s.into())),
        };
        let base = self
            .data
            .node(f.parent)
            .map(|p| p.path.as_str())
            .unwrap_or("");
        let base = if base == "$" { "" } else { base };
        let path = if matches!(f.name, Name::Index(_)) {
            format!("{base}{name}")
        } else if matches!(f.name, Name::Quoted(_))
            && (name.is_empty()
                || name.starts_with(|c: char| c.is_ascii_digit())
                || name.chars().any(|c| !c.is_alphanumeric() && c != '_'))
        {
            format!("{base}[{}]", Json::String(name.clone()))
        } else if base.is_empty() {
            name.clone()
        } else {
            format!("{base}.{name}")
        };
        self.charge(path.len(), at)?;
        if let Some(label) = f.label {
            self.charge(label.len(), at)?
        }
        let value = match f.value {
            Value::UInt(n) => Json::from(n),
            Value::Int(n) => Json::from(n),
            Value::Float(n) if !n.is_finite() => Json::from(n.to_string()),
            Value::Float(n) => Json::from(n),
            Value::Bool(v) => Json::from(v),
            Value::Reference(id) => Json::from(id),
            Value::Text(s) => {
                self.charge(s.len(), at)?;
                Json::from(s)
            }
            Value::NumberToken => Json::from(self.token(f.span, false)?),
            Value::QuotedString => Json::from(self.token(f.span, true)?),
            Value::Lazy => {
                self.data.usage.lazy_count += 1;
                Json::Null
            }
            _ => Json::Null,
        };
        self.data.fields.push(Node {
            id: f.id,
            parent: f.parent,
            name,
            path,
            kind: f.value.kind(),
            value,
            content_len: match f.value {
                Value::BytePrefix(len) => Some(len),
                _ => None,
            },
            spans: vec![f.span.into()],
            logical: None,
            key_span,
            label: f.label.map(str::to_owned),
            computed: f.computed,
            endian: f
                .endian
                .map(|e| if e == Endian::Little { "little" } else { "big" }),
        });
        Ok(())
    }
    fn spans(&mut self, id: Id) -> Result<&mut Vec<Range>> {
        let f = self
            .data
            .fields
            .get_mut(id.checked_sub(1).ok_or_else(bad_id)? as usize)
            .ok_or_else(bad_id)?;
        Ok(&mut f.spans)
    }
}
impl Sink for Collector<'_> {
    fn event(&mut self, ev: Event<'_>) -> Result<()> {
        if matches!(
            ev,
            Event::Check { .. } | Event::Link { .. } | Event::Segment { .. }
        ) {
            self.extra_events += 1;
            if self.extra_events
                > (self.limits.max_fields as usize)
                    .saturating_mul(16)
                    .saturating_add(256)
            {
                return Err(Fault::limit(0, "relation and check budget exhausted"));
            }
        }
        match ev {
            Event::Field(f) => self.add(f)?,
            Event::Finish { id, span } => self.spans(id)?[0] = span.into(),
            Event::Segment { id, span } => self.spans(id)?.push(span.into()),
            Event::Decoded {
                owner,
                transform,
                bytes,
            } => {
                if self.data.node(owner).is_none() || self.data.decoded.contains_key(&owner) {
                    return Err(bad_id());
                }
                if bytes.len() > self.limits.max_decoded.saturating_sub(self.decoded_bytes) {
                    return Err(Fault::limit(0, "decoded byte limit"));
                }
                self.decoded_bytes += bytes.len();
                self.data.decoded.insert(owner, (transform, bytes.to_vec()));
            }
            Event::Mapping { id, owner, span } => {
                let (transform, data) = self.data.decoded.get(&owner).ok_or_else(bad_id)?;
                prism_core::check_range(span.offset, span.len, data.len() as u64)?;
                let f = self
                    .data
                    .fields
                    .get_mut(id.checked_sub(1).ok_or_else(bad_id)? as usize)
                    .ok_or_else(bad_id)?;
                f.logical = Some(Mapping {
                    owner,
                    transform,
                    span: span.into(),
                });
            }
            Event::Link { from, to, relation } => {
                self.charge(relation.len(), 0)?;
                if self.data.node(from).is_none() || self.data.node(to).is_none() {
                    return Err(bad_id());
                }
                self.data.links.push(Link {
                    from,
                    to,
                    relation: relation.into(),
                })
            }
            Event::Diagnostic {
                field,
                severity,
                fault,
            } => self
                .errors
                .push(diagnostic(self.parser, field, severity, fault)),
            Event::Check {
                field,
                name,
                passed,
                rule_index,
            } => {
                self.charge(name.len(), 0)?;
                self.data.checks.push(Check {
                    field,
                    name: name.into(),
                    passed,
                    rule_index,
                });
            }
        }
        Ok(())
    }
}
/// Keep bounded, already observed fields on a fatal read or validation error.
pub fn run(input: &dyn Source, parser: &dyn Parser, limits: Limits) -> Report {
    let mut col = Collector {
        parser,
        input,
        data: Inspection::empty(input.len()),
        errors: vec![],
        limits,
        extra_events: 0,
        decoded_bytes: 0,
    };
    col.data.format = Some(parser.id().into());
    let (result, stats) = {
        let mut ctx = Context::new(input, &mut col, limits);
        let parsed = parser.parse(&mut ctx);
        (
            input
                .verify()
                .and(parsed)
                .and_then(|_| input.checkpoint(&ctx.stats(), 0)),
            ctx.stats(),
        )
    };
    let Collector {
        mut data,
        mut errors,
        ..
    } = col;
    let mut code = 0;
    if let Err(f) = result {
        code = f.kind as u8;
        data.status = if f.kind == Category::Limit {
            "limited"
        } else if f.kind == Category::Cancelled {
            "cancelled"
        } else {
            "partial"
        };
        errors.push(diagnostic(parser, 0, prism_core::Severity::Error, f));
    } else if stats.errors > 0 {
        code = Category::Invalid as u8;
        data.status = "invalid";
    }
    data.validation = if code != 0 && data.status != "invalid" {
        "incomplete"
    } else if stats.errors > 0 {
        "failed"
    } else if data.usage.lazy_count != 0
        || errors
            .iter()
            .any(|d| d.category == Category::Unsupported as u8)
    {
        "incomplete"
    } else if stats.checks > 0 {
        "passed"
    } else {
        "unchecked"
    };
    data.usage.read = stats.read;
    data.usage.steps = stats.steps;
    data.usage.field_count = data.fields.len();
    data.usage.error_count = errors.iter().filter(|d| d.severity == "error").count();
    data.usage.warning_count = errors.iter().filter(|d| d.severity == "warning").count();
    Report {
        data,
        diagnostics: errors,
        exit_code: code,
    }
}
