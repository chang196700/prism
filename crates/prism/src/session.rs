use super::*;

/// Reader selection is explicit state. A supplied schema is always interpreted.
#[derive(Debug, Default)]
pub enum Reader {
    #[default]
    Auto,
    Format(String),
    /// Bind the named parameters of an explicit embedded layout for this session.
    Configured {
        format: String,
        parameters: Vec<(String, u64)>,
    },
    #[cfg(feature = "schema")]
    Schema(Box<schema::Schema>),
}
impl Reader {
    pub fn analyze(&self, input: &dyn Source, limits: Limits) -> Report {
        match self {
            Self::Auto => inspect(input, None, limits),
            Self::Format(id) => inspect(input, Some(id), limits),
            Self::Configured { format, parameters } => {
                Registry::embedded().inspect_with(input, Some(format), limits, parameters)
            }
            #[cfg(feature = "schema")]
            Self::Schema(s) => {
                let mut result = run(input, s.as_ref(), limits);
                let manifest = s.manifest();
                for diagnostic in &mut result.diagnostics {
                    if let Some(loc) = &mut diagnostic.definition {
                        let i = loc.index as usize;
                        loc.source = if loc.rule {
                            manifest.rules.get(i).map(|r| r.source.clone())
                        } else {
                            manifest.modules.get(i).map(|m| m.id.clone())
                        };
                    }
                }
                result.data.schema = serde_json::to_value(manifest).ok();
                result
            }
        }
    }
    pub fn expand(&mut self, path: &str) -> bool {
        #[cfg(feature = "schema")]
        if let Self::Schema(s) = self {
            s.expand_path(path);
            return true;
        }
        let _ = path;
        false
    }
}

/// Retains the source, selection, bounded report and lazy indexes. No UI state is shared.
pub struct Session<S: Source> {
    source: S,
    reader: Reader,
    limits: Limits,
    report: Report,
}
impl<S: Source> Session<S> {
    /// Prepare a format chooser without running any parser, even on a unique
    /// match. The caller may inspect raw bytes or commit a choice with select.
    pub fn preview(source: S, limits: Limits) -> Result<Self> {
        let detection = Registry::embedded().probe(&source, limits)?;
        source.verify()?;
        let report = Report::pending(source.len(), detection);
        Ok(Self {
            source,
            reader: Reader::Auto,
            limits,
            report,
        })
    }

    pub fn new(source: S, reader: Reader, limits: Limits) -> Self {
        let report = reader.analyze(&source, limits);
        Self {
            source,
            reader,
            limits,
            report,
        }
    }
    pub fn monitored(source: S, reader: Reader, limits: Limits, progress: &Progress) -> Self {
        let report = reader.analyze(&progress.source(&source), limits);
        Self {
            source,
            reader,
            limits,
            report,
        }
    }
    pub fn source(&self) -> &S {
        &self.source
    }
    pub fn reader(&self) -> &Reader {
        &self.reader
    }
    pub fn limits(&self) -> Limits {
        self.limits
    }
    pub fn report(&self) -> &Report {
        &self.report
    }
    pub fn into_report(self) -> Report {
        self.report
    }
    pub fn into_parts(self) -> (S, Reader, Limits) {
        (self.source, self.reader, self.limits)
    }
    pub fn get(&self, path: &str) -> Vec<&Node> {
        self.report.data.get(path)
    }
    pub fn read_field(&self, id: Id, start: u64, dst: &mut [u8]) -> Result<()> {
        self.report.data.read_field(&self.source, id, start, dst)
    }
    pub fn locate(&self, at: u64, bit: Option<u8>) -> Vec<&Node> {
        self.report.data.locate(at, bit)
    }
    /// Re-evaluate a schema from the immutable snapshot. No replay of any external side effects.
    pub fn expand(&mut self, path: &str) -> Result<()> {
        if !self.reader.expand(path) {
            return Err(Fault::new(
                Category::Unsupported,
                "schema.required",
                0,
                "only schema instances can be expanded",
            ));
        }
        self.source.verify()?;
        self.report = self.reader.analyze(&self.source, self.limits);
        Ok(())
    }
    pub fn select(&mut self, reader: Reader) -> Result<()> {
        self.source.verify()?;
        self.report = reader.analyze(&self.source, self.limits);
        self.reader = reader;
        Ok(())
    }
}
impl Session<FileSource> {
    pub fn open(path: impl AsRef<Path>, reader: Reader, limits: Limits) -> Result<Self> {
        Ok(Self::new(FileSource::open(path)?, reader, limits))
    }
}
