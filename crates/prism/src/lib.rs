//! The in-process static inspection SDK used by Prism's frontends.
#![forbid(unsafe_code)]
mod session;
pub use prism_core as core;
pub use prism_core::{
    Category, Context, Event, Fault, Id, Limits, Memory, Parser, Result, Sink, Source, Span,
};
pub use prism_engine::*;
pub use prism_formats as formats;
#[cfg(feature = "schema")]
pub use prism_schema as schema;
pub use session::{Reader, Session};

use std::path::Path;

/// A registry can borrow application-defined parsers and loaded descriptions.
/// Names are unique and probes never see more than PROBE_LIMIT bytes.
#[derive(Default)]
pub struct Registry<'a> {
    parsers: Vec<&'a dyn Parser>,
    includes_catalog: bool,
}
impl<'a> Registry<'a> {
    pub fn builtins() -> Self {
        Self::embedded()
    }
    pub fn embedded() -> Self {
        Self {
            includes_catalog: true,
            parsers: formats::EMBEDDED.iter().map(|p| p as &dyn Parser).collect(),
        }
    }
    pub fn register(&mut self, parser: &'a dyn Parser) -> Result<()> {
        if parser.id().is_empty() || self.find(parser.id()).is_some() {
            return Err(Fault::new(
                Category::Schema,
                "format.duplicate",
                0,
                "empty or duplicate parser ID",
            ));
        }
        self.parsers.push(parser);
        Ok(())
    }
    pub fn iter(&self) -> impl Iterator<Item = &'a dyn Parser> + '_ {
        self.parsers.iter().copied()
    }
    pub fn find(&self, id: &str) -> Option<&'a dyn Parser> {
        if self.includes_catalog
            && let Some(d) = formats::find(id)
        {
            return Some(d);
        }
        self.iter().find(|p| p.id() == id)
    }
    pub fn probe(&self, input: &dyn Source, limits: Limits) -> Result<Detection> {
        detect(input, self.iter(), limits.max_read)
    }
    pub fn inspect(&self, input: &dyn Source, format: Option<&str>, limits: Limits) -> Report {
        self.inspect_with(input, format, limits, &[])
    }

    fn inspect_with(
        &self,
        input: &dyn Source,
        format: Option<&str>,
        limits: Limits,
        parameters: &[(String, u64)],
    ) -> Report {
        let mut found = None;
        let id = if let Some(id) = format {
            id
        } else {
            let d = match self.probe(input, limits) {
                Ok(d) => d,
                Err(e) => return Report::failure(input.len(), None, e),
            };
            found = Some(d);
            match found.as_ref().unwrap().unique() {
                Ok(id) => id,
                Err(e) => return Report::failure(input.len(), found, e),
            }
        };
        let Some(parser) = self.find(id) else {
            return Report::failure(
                input.len(),
                found,
                Fault::new(
                    Category::Unsupported,
                    "format.unsupported",
                    0,
                    "format is not registered",
                ),
            );
        };
        let descriptor = self
            .includes_catalog
            .then(|| formats::find(parser.id()))
            .flatten();
        let mut report = match descriptor {
            Some(desc) if !parameters.is_empty() => {
                let params: Vec<_> = parameters.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                run(input, &desc.with_parameters(&params), limits)
            }
            _ => run(input, parser, limits),
        };
        report.data.detection = found;
        if let Some(desc) = descriptor {
            for diag in &mut report.diagnostics {
                if let Some(loc) = &mut diag.definition {
                    loc.source = desc
                        .modules()
                        .nth(loc.index as usize)
                        .map(|(id, _)| id.to_string());
                }
            }
            let imports: Vec<_> = desc.modules().skip(1).map(|(id, _)| id).collect();
            let modules:Vec<_>=desc.modules().enumerate().map(|(i,(name,hash))|{
                serde_json::json!({"id":name,"sha256":hash,"imports":if i==0{imports.as_slice()}else{&[]}})
            }).collect();
            report.data.schema = Some(serde_json::json!({
                "version":1, "dialect":"prism","storage":"embedded","entry":desc.id,
                "description":desc.description,"revision":desc.version,
                "modules":modules,"exact":desc.exact,"normalized":desc.exact,
                "compatible":desc.exact,"rules":[]
            }));
            if !parameters.is_empty()
                && let Some(schema) = &mut report.data.schema
            {
                schema["parameters"] = serde_json::json!(parameters);
            }
        }
        report
    }
}
pub fn inspect(input: &dyn Source, format: Option<&str>, limits: Limits) -> Report {
    Registry::embedded().inspect(input, format, limits)
}
pub fn inspect_bytes(bytes: &[u8], format: Option<&str>) -> Report {
    inspect(&Memory(bytes), format, Limits::default())
}
pub fn inspect_file(
    path: impl AsRef<Path>,
    format: Option<&str>,
    limits: Limits,
) -> Result<Report> {
    Ok(inspect(&FileSource::open(path)?, format, limits))
}

/// Resolve explicit bundled descriptions without consulting the current
/// directory. Ordinary paths remain available for local extensions.
#[cfg(feature = "schema")]
pub fn load_schema(path: impl AsRef<Path>) -> schema::Load<schema::Schema> {
    let path = path.as_ref();
    if let Some(id) = path.to_str().and_then(|p| p.strip_prefix("@ksy/")) {
        let entry = formats::find(id)
            .and_then(|d| d.ksy)
            .ok_or_else(|| schema::Error {
                file: path.display().to_string(),
                line: 0,
                column: 0,
                message: "unknown embedded KSY entry".into(),
            })?;
        return schema::Schema::from_ksy_bundle(entry, formats::KSY_FILES);
    }
    schema::Schema::load(path)
}
