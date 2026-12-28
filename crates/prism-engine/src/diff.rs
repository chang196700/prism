use crate::{Inspection, Node};
use prism_core::{Fault, Limits, Result, Source};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct ByteDiff {
    pub start: u64,
    pub end: u64,
}
/// Compare absolute positions, merging adjacent differing bytes. A length
/// change is represented by its entire unmatched suffix.
pub fn diff_bytes(a: &dyn Source, b: &dyn Source, limits: Limits) -> Result<Vec<ByteDiff>> {
    let common = a.len().min(b.len());
    let end = a.len().max(b.len());
    if common > limits.max_read / 2 {
        return Err(Fault::limit(0, "diff read limit exceeded"));
    }
    let mut ranges = vec![];
    let mut start = None;
    let mut at = 0;
    let mut lhs = [0; 8192];
    let mut rhs = [0; 8192];
    while at < common {
        let n = (common - at).min(lhs.len() as u64) as usize;
        a.read_at(at, &mut lhs[..n])?;
        b.read_at(at, &mut rhs[..n])?;
        for i in 0..n {
            let pos = at + i as u64;
            if lhs[i] != rhs[i] {
                start.get_or_insert(pos);
            } else if let Some(lo) = start.take() {
                if ranges.len() >= limits.max_fields as usize {
                    return Err(Fault::limit(pos, "diff range limit exceeded"));
                }
                ranges.push(ByteDiff {
                    start: lo,
                    end: pos,
                });
            }
        }
        at += n as u64;
    }
    if common < end {
        start.get_or_insert(common);
    }
    if let Some(lo) = start {
        if ranges.len() >= limits.max_fields as usize {
            return Err(Fault::limit(lo, "diff range limit exceeded"));
        }
        ranges.push(ByteDiff { start: lo, end })
    }
    a.verify()?;
    b.verify()?;
    Ok(ranges)
}
#[derive(Serialize)]
pub struct FieldDiff<'a> {
    pub path: &'a str,
    pub occurrence: usize,
    pub before: Option<&'a Node>,
    pub after: Option<&'a Node>,
}
/// Align by path and occurrence, never by an unstable arena index.
pub fn diff_fields<'a>(left: &'a Inspection, right: &'a Inspection) -> Vec<FieldDiff<'a>> {
    let mut groups = BTreeMap::<&str, (Vec<&Node>, Vec<&Node>)>::new();
    for f in left.fields() {
        groups.entry(&f.path).or_default().0.push(f)
    }
    for f in right.fields() {
        groups.entry(&f.path).or_default().1.push(f)
    }
    let mut diffs = Vec::new();
    for (path, (a, b)) in groups {
        for i in 0..a.len().max(b.len()) {
            let before = a.get(i).copied();
            let after = b.get(i).copied();
            if let (Some(l), Some(r)) = (before, after)
                && l.kind == r.kind
                && l.value == r.value
                && l.spans == r.spans
                && l.label == r.label
                && l.endian == r.endian
                && l.content_len == r.content_len
                && l.logical == r.logical
            {
                continue;
            }
            diffs.push(FieldDiff {
                path,
                occurrence: i,
                before,
                after,
            })
        }
    }
    diffs
}
