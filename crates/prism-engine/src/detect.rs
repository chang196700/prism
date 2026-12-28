use prism_core::{Category, Confidence, Fault, Parser, Result, Source};
use serde::Serialize;

/// A probe sees at most this many bytes and has no handle to the underlying file.
pub const PROBE_LIMIT: usize = 4096;
#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub format: String,
    pub confidence: &'static str,
    pub reason: String,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct Detection {
    pub candidates: Vec<Candidate>,
    pub bytes_examined: usize,
    pub byte_limit: usize,
}
impl Detection {
    pub fn unique(&self) -> Result<&str> {
        match self.candidates.as_slice() {
            [one] => Ok(&one.format),
            [] => Err(Fault::new(
                Category::Unsupported,
                "format.unknown",
                0,
                "no matching signature. Select a format or schema explicitly",
            )),
            _ => Err(Fault::new(
                Category::Unsupported,
                "format.ambiguous",
                0,
                "multiple candidates. Select one format explicitly",
            )),
        }
    }
}
pub fn detect<'a>(
    src: &dyn Source,
    parsers: impl IntoIterator<Item = &'a dyn Parser>,
    budget: u64,
) -> Result<Detection> {
    let limit = budget.min(PROBE_LIMIT as u64) as usize;
    let mut enabled = parsers
        .into_iter()
        .filter(|p| p.capabilities().probe)
        .peekable();
    if enabled.peek().is_none() {
        return Ok(Detection {
            byte_limit: limit,
            ..Default::default()
        });
    }
    let n = src.len().min(limit as u64) as usize;
    if n == 0 && !src.is_empty() {
        return Err(Fault::limit(0, "probe budget exhausted"));
    }
    let mut data = [0; PROBE_LIMIT];
    let prefix = &mut data[..n];
    src.read_at(0, prefix)?;
    let mut candidates = Vec::new();
    for p in enabled {
        if let Some(ev) = p.probe(prefix, src.len()) {
            candidates.push((
                ev.level,
                Candidate {
                    format: p.id().into(),
                    confidence: match ev.level {
                        Confidence::Low => "low",
                        Confidence::Medium => "medium",
                        Confidence::High => "high",
                    },
                    reason: ev.reason.to_owned(),
                },
            ));
        }
    }
    candidates.sort_by_key(|(c, _)| std::cmp::Reverse(*c));
    Ok(Detection {
        candidates: candidates.into_iter().map(|(_, c)| c).collect(),
        bytes_examined: n,
        byte_limit: limit,
    })
}
