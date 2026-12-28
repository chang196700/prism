//! Static, read-only schema loading and bounded interpretation for Prism DSL and KSY.
#![forbid(unsafe_code)]

mod runtime;
pub use runtime::Trace;
mod dsl;
mod expr;
mod ir;
mod layout;
mod loader;
mod rules;
mod yaml;

use ir::Types;
pub use loader::{Manifest, Module};
pub use rules::RuleInfo;
use std::{fmt, path::Path};
pub type Load<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub struct Error {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
}
impl Error {
    fn new(msg: impl Into<String>) -> Self {
        Self {
            file: String::new(),
            line: 0,
            column: 0,
            message: msg.into(),
        }
    }
    fn at(mut self, line: usize, column: usize) -> Self {
        if self.line == 0 {
            self.line = line;
            self.column = column;
        }
        self
    }
    fn file(mut self, path: impl AsRef<Path>) -> Self {
        if self.file.is_empty() {
            self.file = path.as_ref().display().to_string()
        }
        self
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.file.is_empty() {
            write!(f, "{}:", self.file)?
        }
        if self.line > 0 {
            write!(f, "{}:{}: ", self.line, self.column)?
        }
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Expansion {
    /// Evaluate dependencies and emit other instances as lazy placeholders.
    #[default]
    Lazy,
    /// Follow just the requested paths, including all intervening instances.
    Paths(Vec<String>),
    /// Visit all reachable instances, with cycle and resource limits.
    All,
}
#[derive(Debug)]
pub struct Schema {
    layout: Option<layout::Layout>,
    defs: Types,
    entry: String,
    manifest: Manifest,
    rules: Vec<rules::Rule>,
    expansion: Expansion,
}
impl Schema {
    pub fn load(path: impl AsRef<Path>) -> Load<Self> {
        loader::load(path.as_ref(), None)
    }
    pub fn load_in(path: impl AsRef<Path>, root: impl AsRef<Path>) -> Load<Self> {
        loader::load(path.as_ref(), Some(root.as_ref()))
    }
    pub fn from_ksy(src: &str) -> Load<Self> {
        loader::memory(src, true)
    }
    /// Resolve a KSY entry and all of its imports entirely in memory.
    pub fn from_ksy_bundle(entry: &str, files: &[(&str, &str)]) -> Load<Self> {
        loader::bundle(entry, files)
    }
    /// Validate and collect a KSY import closure for offline deployment.
    pub fn package_ksy(
        path: impl AsRef<Path>,
        root: impl AsRef<Path>,
    ) -> Load<std::collections::BTreeMap<String, String>> {
        loader::package_ksy(path.as_ref(), root.as_ref())
    }
    pub fn from_dsl(src: &str) -> Load<Self> {
        loader::memory(src, false)
    }
    /// Portable read-only program produced by a layout declaration.
    pub fn layout_bytes(&self) -> Option<&[u8]> {
        self.layout.as_ref().map(|l| l.bytes.as_slice())
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn expand_path(&mut self, path: &str) {
        match &mut self.expansion {
            Expansion::All => {}
            Expansion::Lazy => self.expansion = Expansion::Paths(vec![path.to_owned()]),
            Expansion::Paths(paths) => {
                if !paths.iter().any(|p| p == path) {
                    paths.push(path.to_owned())
                }
            }
        }
    }
    pub fn set_expansion(&mut self, mode: Expansion) {
        self.expansion = mode
    }
    pub fn with_expansion(mut self, mode: Expansion) -> Self {
        self.set_expansion(mode);
        self
    }
    pub fn with_rules(mut self, path: impl AsRef<Path>) -> Load<Self> {
        let p = path.as_ref();
        let src = loader::read(p)?;
        self.add_rules(&p.display().to_string(), &src, 0)?;
        Ok(self)
    }
    pub fn with_rule_text(mut self, label: &str, src: &str) -> Load<Self> {
        self.add_rules(label, src, 0)?;
        Ok(self)
    }
    pub fn entry(&self) -> &str {
        &self.entry
    }
}

#[cfg(test)]
mod load_tests {
    use super::*;
    #[test]
    fn official_closures() {
        for (name, n) in [
            ("executable/elf", 1),
            ("image/png", 3),
            ("network/ipv4_packet", 6),
            ("network/tcp_segment", 1),
        ] {
            let s = Schema::load(format!("../../formats/ksy/{name}.ksy")).unwrap();
            assert_eq!(s.manifest.modules.len(), n);
        }
    }
    #[test]
    fn frames() {
        for suffix in ["ksy", "prism"] {
            assert_eq!(
                Schema::load(format!("../../samples/frame.{suffix}"))
                    .unwrap()
                    .entry(),
                "sample"
            )
        }
    }
}
