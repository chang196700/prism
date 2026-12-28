//! Stable, language-neutral report projections. Serialize by reference, never
//! building an intermediate tree of JSON values for a complete document.
use crate::{Check, Detection, Diagnostic, Link, Node, REPORT_VERSION, Report, Usage};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Json,
    Ndjson,
}
pub enum Projection<'a> {
    Full,
    Validation,
    Selected(Vec<&'a Node>),
}
#[derive(Serialize)]
struct Header<'a> {
    version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
    format: Option<&'a str>,
    size: u64,
    status: &'static str,
    validation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detection: Option<&'a Detection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<&'a Value>,
    usage: &'a Usage,
    exit_code: u8,
}
#[derive(Serialize)]
struct Document<'a, T> {
    #[serde(flatten)]
    head: Header<'a>,
    fields: T,
    checks: &'a [Check],
    links: &'a [Link],
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostics: Option<&'a [Diagnostic]>,
}
#[derive(Serialize)]
struct Line<'a, T> {
    version: u32,
    #[serde(rename = "type")]
    kind: &'a str,
    data: T,
}
fn line(out: &mut dyn Write, kind: &str, data: impl Serialize) -> io::Result<()> {
    serde_json::to_writer(
        &mut *out,
        &Line {
            version: REPORT_VERSION,
            kind,
            data,
        },
    )?;
    out.write_all(b"\n")
}

impl Report {
    /// Diagnostics can accompany an exported file or be routed separately (CLI stderr).
    pub fn export(
        &self,
        out: &mut dyn Write,
        encoding: Encoding,
        view: Projection<'_>,
        source: Option<&str>,
        include_diagnostics: bool,
    ) -> io::Result<()> {
        let data = &self.data;
        let selected = matches!(view, Projection::Selected(_));
        let exit_code = if matches!(view, Projection::Validation) {
            self.validation_exit()
        } else {
            self.exit_code
        };
        let head = Header {
            source,
            version: REPORT_VERSION,
            format: data.format.as_deref(),
            size: data.size,
            status: data.status,
            validation: data.validation,
            detection: data.detection.as_ref(),
            schema: data.schema.as_ref(),
            usage: &data.usage,
            exit_code,
        };
        let checks = if selected { &[] } else { data.checks() };
        let links = if matches!(view, Projection::Full) {
            data.links()
        } else {
            &[]
        };
        let diagnostics = include_diagnostics.then_some(&self.diagnostics[..]);
        let fields = if matches!(view, Projection::Full) {
            data.fields()
        } else {
            &[]
        };
        match encoding {
            Encoding::Json => {
                match view {
                    Projection::Selected(ref subset) => serde_json::to_writer(
                        &mut *out,
                        &Document {
                            head,
                            fields: subset,
                            checks,
                            links,
                            diagnostics,
                        },
                    )?,
                    _ => serde_json::to_writer(
                        &mut *out,
                        &Document {
                            head,
                            fields,
                            checks,
                            links,
                            diagnostics,
                        },
                    )?,
                }
                out.write_all(b"\n")
            }
            Encoding::Ndjson => {
                line(out, "report", &head)?;
                for node in fields {
                    line(out, "field", node)?
                }
                if let Projection::Selected(nodes) = view {
                    for node in nodes {
                        line(out, "field", node)?
                    }
                }
                for link in links {
                    line(out, "link", link)?
                }
                for check in checks {
                    line(out, "check", check)?
                }
                for d in diagnostics.into_iter().flatten() {
                    line(out, "diagnostic", d)?
                }
                line(
                    out,
                    "end",
                    serde_json::json!({"status":head.status,"exit_code":exit_code}),
                )
            }
        }
    }
}
