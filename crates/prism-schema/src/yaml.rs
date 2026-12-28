//! Read KSY scalars as written. YAML implicit timestamp and boolean coercion
//! would change valid names and numeric keys before the KSY compiler sees them.
use crate::{Error, Load};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use yaml_rust2::{
    parser::{Event, Parser},
    scanner::Marker,
};

pub enum Value {
    Text(String),
    Seq(Vec<Item>),
    Map(Vec<(String, Item)>),
}
pub struct Item {
    pub line: usize,
    pub column: usize,
    pub value: Value,
}
impl Item {
    pub fn error(&self, s: impl Into<String>) -> Error {
        Error::new(s).at(self.line, self.column)
    }
    pub fn map(&self) -> Load<&[(String, Self)]> {
        match &self.value {
            Value::Map(m) => Ok(m),
            _ => Err(self.error("expected a mapping")),
        }
    }
    pub fn seq(&self) -> Load<&[Self]> {
        match &self.value {
            Value::Seq(m) => Ok(m),
            _ => Err(self.error("expected a list")),
        }
    }
    pub fn scalar(&self) -> Load<&str> {
        match &self.value {
            Value::Text(s) => Ok(s),
            _ => Err(self.error("expected a scalar")),
        }
    }
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.map()
            .ok()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
    pub fn required(&self, key: &str) -> Load<&Self> {
        self.get(key)
            .ok_or_else(|| self.error(format!("missing '{key}'")))
    }
    pub fn text(&self, key: &str) -> Load<Option<&str>> {
        self.get(key).map(Item::scalar).transpose()
    }
    pub fn flag(&self, key: &str, default: bool) -> Load<bool> {
        match self.text(key)? {
            None => Ok(default),
            Some("true") => Ok(true),
            Some("false") => Ok(false),
            _ => Err(self.error(format!("expected a boolean for {key}"))),
        }
    }
    pub fn allow(&self, keys: &[&str]) -> Load<()> {
        for (k, v) in self.map()? {
            if !k.starts_with('-')
                && !keys.contains(&k.as_str())
                && !matches!(k.as_str(), "doc" | "doc-ref" | "to-string")
            {
                return Err(v.error(format!("unsupported KSY key '{k}'")));
            }
        }
        Ok(())
    }
    pub fn references(&self, names: &mut BTreeSet<String>) {
        match &self.value {
            Value::Text(s) => names.extend(
                s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .filter(|s| !s.is_empty())
                    .map(String::from),
            ),
            Value::Seq(items) => {
                for item in items {
                    item.references(names)
                }
            }
            Value::Map(items) => {
                for (k, item) in items {
                    if !matches!(k.as_str(), "doc" | "doc-ref" | "to-string" | "-prism") {
                        item.references(names)
                    }
                }
            }
        }
    }
    fn independent(&self, used: Option<&BTreeSet<String>>, key: &str) -> bool {
        used.is_some_and(|names| !names.contains(key)) && self.get("value").is_some()
    }
    pub fn canonical(
        &self,
        out: &mut Sha256,
        used: Option<&BTreeSet<String>>,
        instances: bool,
        omitted: &mut BTreeSet<String>,
    ) {
        match &self.value {
            Value::Text(t) => {
                out.update([0]);
                hash_part(out, t.as_bytes())
            }
            Value::Seq(xs) => {
                out.update([1]);
                for x in xs {
                    x.canonical(out, used, false, omitted)
                }
                out.update([2])
            }
            Value::Map(xs) => {
                out.update([3]);
                let mut sorted: Vec<_> = xs.iter().collect();
                sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                for (k, v) in sorted {
                    if k == "-prism" {
                        continue;
                    }
                    if instances && v.independent(used, k) {
                        omitted.insert(k.clone());
                        continue;
                    }
                    if k == "instances"
                        && used.is_some()
                        && let Ok(items) = v.map()
                        && items.iter().all(|(n, item)| item.independent(used, n))
                    {
                        omitted.extend(items.iter().map(|(n, _)| n.clone()));
                        continue;
                    }
                    out.update([4]);
                    hash_part(out, k.as_bytes());
                    v.canonical(out, used, k == "instances", omitted)
                }
                out.update([5]);
            }
        }
    }
}
pub fn hash_part(out: &mut Sha256, bytes: &[u8]) {
    out.update((bytes.len() as u64).to_be_bytes());
    out.update(bytes)
}
type Input<'a> = Parser<std::str::Chars<'a>>;
fn next(p: &mut Input<'_>) -> Load<(Event, Marker)> {
    p.next_token()
        .map_err(|e| Error::new(e.info()).at(e.marker().line(), e.marker().col() + 1))
}
fn read(
    p: &mut Input<'_>,
    (event, mark): (Event, Marker),
    depth: u8,
    budget: &mut usize,
) -> Load<Item> {
    let line = mark.line();
    let column = mark.col() + 1;
    let fail = |s: &str| Error::new(s).at(line, column);
    if depth > 48 || *budget == 0 {
        return Err(fail("schema node or depth limit"));
    }
    *budget -= 1;
    let value = match event {
        Event::Scalar(s, _, 0, None) => Value::Text(s),
        Event::SequenceStart(0, None) => {
            let mut list = vec![];
            loop {
                let v = next(p)?;
                if v.0 == Event::SequenceEnd {
                    break;
                }
                list.push(read(p, v, depth + 1, budget)?);
            }
            Value::Seq(list)
        }
        Event::MappingStart(0, None) => {
            let mut map = vec![];
            let mut keys = BTreeSet::new();
            loop {
                let (e, m) = next(p)?;
                if e == Event::MappingEnd {
                    break;
                }
                let Event::Scalar(key, _, 0, None) = e else {
                    return Err(fail("scalar map keys required"));
                };
                if !keys.insert(key.clone()) {
                    return Err(
                        Error::new(format!("duplicate key '{key}'")).at(m.line(), m.col() + 1)
                    );
                }
                let v = next(p)?;
                map.push((key, read(p, v, depth + 1, budget)?))
            }
            Value::Map(map)
        }
        _ => return Err(fail("invalid YAML or unsupported tag, alias or anchor")),
    };
    Ok(Item {
        line,
        column,
        value,
    })
}
pub fn parse(src: &str) -> Load<Item> {
    let mut parser = Parser::new_from_str(src);
    if next(&mut parser)?.0 != Event::StreamStart || next(&mut parser)?.0 != Event::DocumentStart {
        return Err(Error::new("expected a YAML document"));
    }
    let first = next(&mut parser)?;
    let item = read(&mut parser, first, 0, &mut 100_000)?;
    if next(&mut parser)?.0 != Event::DocumentEnd || next(&mut parser)?.0 != Event::StreamEnd {
        return Err(Error::new("exactly one KSY document is required"));
    }
    Ok(item)
}
