use crate::Detection;
use prism_core::{Category, Fault, Id, Severity, Span};
use serde::Serialize;
use serde_json::Value;
use std::sync::OnceLock;

pub const REPORT_VERSION: u32 = 1;

/// Offsets and lengths are in the original input. Bit zero is MSB unless lsb is true.
/// For a transformation without an exact inverse, approximate marks its input envelope.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Range {
    pub offset: u64,
    pub len: u64,
    pub bit: u8,
    pub width: u8,
    pub lsb: bool,
    pub approximate: bool,
}
impl From<Span> for Range {
    fn from(s: Span) -> Self {
        Self {
            offset: s.offset,
            len: s.len,
            bit: s.bit,
            width: s.width,
            lsb: s.lsb,
            approximate: s.approximate,
        }
    }
}
impl Range {
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }
    pub fn contains(&self, at: u64, msb_bit: Option<u8>) -> bool {
        if at < self.offset || at >= self.end() || msb_bit.is_some_and(|b| b >= 8) {
            return false;
        }
        if self.width == 0 {
            return true;
        }
        let Some(b) = msb_bit else { return true };
        let bit = (at - self.offset)
            .saturating_mul(8)
            .saturating_add(if self.lsb { 7 - b } else { b } as u64);
        bit >= self.bit as u64 && bit < self.bit as u64 + self.width as u64
    }
}
#[derive(Debug, Serialize, PartialEq)]
pub struct Mapping {
    pub owner: Id,
    pub transform: &'static str,
    pub span: Range,
}
#[derive(Debug, Serialize, PartialEq)]
pub struct Node {
    pub id: Id,
    pub parent: Id,
    pub name: String,
    pub path: String,
    pub kind: &'static str,
    pub value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endian: Option<&'static str>,
    pub computed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_span: Option<Range>,
    pub spans: Vec<Range>,
    /// Present for byte values that exclude a terminator or trailing padding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical: Option<Mapping>,
}
impl Node {
    pub fn covers(&self, offset: u64) -> bool {
        self.spans.iter().any(|s| s.contains(offset, None))
    }
    pub fn display_value(&self) -> String {
        match self.kind {
            "array" | "struct" => String::new(),
            "lazy" => "…".to_owned(),
            "bytes" => format!("{} B", self.byte_len()),
            "number" => self.value.as_str().unwrap_or_default().into(),
            _ => self.value.to_string(),
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Link {
    pub from: Id,
    pub to: Id,
    pub relation: String,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Check {
    pub field: Id,
    pub name: String,
    pub passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<u32>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Definition {
    pub index: u32,
    pub rule: bool,
    pub line: u32,
    pub column: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Diagnostic {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition: Option<Definition>,
    pub field: Id,
    pub severity: &'static str,
    pub code: String,
    pub offset: u64,
    pub message: String,
    pub category: u8,
}
impl Diagnostic {
    pub fn new(field: Id, severity: Severity, f: Fault) -> Self {
        Self {
            field,
            definition: f.definition.map(|d| Definition {
                index: d.index,
                rule: d.rule,
                line: d.line,
                column: d.column,
                source: None,
            }),
            severity: match severity {
                Severity::Info => "info",
                Severity::Warning => "warning",
                Severity::Error => "error",
            },
            code: f.code.into(),
            offset: f.at,
            message: f.message.into(),
            category: f.kind as u8,
        }
    }
    pub fn fatal(f: Fault) -> Self {
        Self::new(0, Severity::Error, f)
    }
}
#[derive(Debug, Default, Serialize)]
pub struct Usage {
    pub steps: u64,
    pub read: u64,
    pub text_bytes: usize,
    pub field_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub lazy_count: usize,
}

#[derive(Debug, Serialize)]
pub struct Inspection {
    pub version: u32,
    pub format: Option<String>,
    pub size: u64,
    pub status: &'static str,
    pub validation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection: Option<Detection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    pub usage: Usage,
    pub(crate) fields: Vec<Node>,
    pub(crate) links: Vec<Link>,
    pub(crate) checks: Vec<Check>,
    #[serde(skip)]
    pub(crate) decoded: std::collections::BTreeMap<Id, (&'static str, Vec<u8>)>,
    #[serde(skip)]
    path_index: OnceLock<Vec<usize>>,
    #[serde(skip)]
    range_index: OnceLock<Vec<Entry>>,
    #[serde(skip)]
    relation_index: OnceLock<Vec<(Id, usize)>>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub data: Inspection,
    pub diagnostics: Vec<Diagnostic>,
    pub exit_code: u8,
}

/// Balanced interval index. For each implicit subtree, max_end allows
/// skipping every interval in the subtree in a single comparison.
#[derive(Debug)]
struct Entry {
    range: Range,
    id: Id,
    max_end: u64,
}
fn build(entries: &mut [Entry]) -> u64 {
    if entries.is_empty() {
        return 0;
    }
    let (l, r) = entries.split_at_mut(entries.len() / 2);
    let (mid, r) = r.split_first_mut().unwrap();
    mid.max_end = mid.range.end().max(build(l)).max(build(r));
    mid.max_end
}
fn hits(entries: &[Entry], at: u64, bit: Option<u8>, out: &mut Vec<Id>) {
    if entries.is_empty() {
        return;
    }
    let (left, right) = entries.split_at(entries.len() / 2);
    let (node, right) = right.split_first().unwrap();
    if node.max_end <= at {
        return;
    }
    hits(left, at, bit, out);
    if node.range.offset <= at {
        if node.range.contains(at, bit) {
            out.push(node.id)
        }
        hits(right, at, bit, out);
    }
}

impl Inspection {
    pub(crate) fn empty(size: u64) -> Self {
        Self {
            version: REPORT_VERSION,
            format: None,
            size,
            status: "ok",
            validation: "unchecked",
            detection: None,
            schema: None,
            usage: Usage::default(),
            fields: vec![],
            links: vec![],
            checks: vec![],
            decoded: Default::default(),
            path_index: OnceLock::new(),
            range_index: OnceLock::new(),
            relation_index: OnceLock::new(),
        }
    }
    pub fn decoded_bytes(&self, id: Id) -> Option<&[u8]> {
        let node = self.node(id)?;
        let mapping = node.logical.as_ref()?;
        let data = &self.decoded.get(&mapping.owner)?.1;
        let start = usize::try_from(mapping.span.offset).ok()?;
        data.get(start..)?
            .get(..usize::try_from(node.byte_len()).ok()?)
    }
    pub fn fields(&self) -> &[Node] {
        &self.fields
    }
    pub fn links(&self) -> &[Link] {
        &self.links
    }
    /// Incoming and outgoing edges in emission order. Self-links appear once.
    pub fn relations(&self, id: Id) -> impl Iterator<Item = &Link> {
        let index = self.relation_index.get_or_init(|| {
            let mut entries = Vec::with_capacity(self.links.len().saturating_mul(2));
            for (i, link) in self.links.iter().enumerate() {
                entries.push((link.from, i));
                if link.to != link.from {
                    entries.push((link.to, i));
                }
            }
            entries.sort_unstable();
            entries
        });
        let start = index.partition_point(|(node, _)| *node < id);
        index[start..]
            .iter()
            .take_while(move |(node, _)| *node == id)
            .map(|(_, i)| &self.links[*i])
    }
    pub fn checks(&self) -> &[Check] {
        &self.checks
    }
    pub fn node(&self, id: Id) -> Option<&Node> {
        self.fields.get(id.checked_sub(1)? as usize)
    }
    /// Duplicate JSON keys deliberately yield multiple fields in source order.
    pub fn get(&self, path: &str) -> Vec<&Node> {
        let path = path
            .strip_prefix("$.")
            .or_else(|| path.strip_prefix('$').filter(|s| s.starts_with('[')))
            .unwrap_or(path);
        let sorted = self.path_index.get_or_init(|| {
            let mut ids = (0..self.fields.len()).collect::<Vec<_>>();
            ids.sort_unstable_by(|a, b| {
                self.fields[*a]
                    .path
                    .cmp(&self.fields[*b].path)
                    .then_with(|| a.cmp(b))
            });
            ids
        });
        let first = sorted.partition_point(|i| self.fields[*i].path.as_str() < path);
        sorted[first..]
            .iter()
            .map(|i| &self.fields[*i])
            .take_while(|f| f.path == path)
            .collect()
    }
    /// Bit numbers here are always physical MSB-first. Also matches JSON key spans.
    pub fn locate(&self, at: u64, bit: Option<u8>) -> Vec<&Node> {
        let tree = self.range_index.get_or_init(|| {
            let mut v = Vec::new();
            for f in &self.fields {
                for &range in f
                    .spans
                    .iter()
                    .chain(f.key_span.iter())
                    .filter(|s| s.len != 0)
                {
                    v.push(Entry {
                        range,
                        id: f.id,
                        max_end: 0,
                    })
                }
            }
            v.sort_unstable_by_key(|i| i.range.offset);
            build(&mut v);
            v
        });
        let mut ids = Vec::new();
        hits(tree, at, bit, &mut ids);
        ids.sort_unstable();
        ids.dedup();
        ids.into_iter().filter_map(|id| self.node(id)).collect()
    }
    pub fn search<'a, 'b>(
        &'a self,
        query: &'b str,
    ) -> impl Iterator<Item = &'a Node> + use<'a, 'b> {
        self.fields.iter().filter(move |n| {
            n.path.contains(query)
                || n.label.as_deref().is_some_and(|s| s.contains(query))
                || n.value
                    .as_str()
                    .map_or_else(|| n.display_value().contains(query), |v| v.contains(query))
        })
    }
}
impl Report {
    /// A probe-only snapshot. No reader has been run and selection is not an error.
    pub fn pending(len: u64, detection: Detection) -> Self {
        let mut data = Inspection::empty(len);
        data.status = "needs_selection";
        data.detection = Some(detection);
        Self {
            data,
            diagnostics: Vec::new(),
            exit_code: 0,
        }
    }

    pub fn failure(len: u64, detection: Option<Detection>, fault: Fault) -> Self {
        let mut data = Inspection::empty(len);
        data.status = if fault.kind == Category::Unsupported && fault.code.starts_with("format.") {
            "needs_selection"
        } else {
            "failed"
        };
        data.detection = detection;
        data.usage.error_count = 1;
        Self {
            data,
            diagnostics: vec![Diagnostic::fatal(fault)],
            exit_code: fault.kind as u8,
        }
    }
    /// Strict validation never reports a pass for checks that require missing context.
    pub fn validation_exit(&self) -> u8 {
        if self.exit_code != 0 {
            self.exit_code
        } else if self.data.validation == "passed" {
            0
        } else {
            Category::Unsupported as u8
        }
    }
}
