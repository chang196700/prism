use super::{Compiler, Layout};
use crate::{
    Error, Load, Manifest, Module, Schema,
    expr::ident,
    loader::{MAX_SOURCE, read},
    yaml::hash_part,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) fn lines(s: &str) -> impl Iterator<Item = (usize, &str)> {
    s.lines().enumerate().filter_map(|(i, line)| {
        let s = line.trim();
        (!s.is_empty() && !s.starts_with('#')).then_some((i + 1, s))
    })
}
pub(crate) fn is_layout(s: &str) -> bool {
    lines(s)
        .next()
        .is_some_and(|(_, line)| line.starts_with("layout "))
}

pub(crate) fn load(s: &str, path: &Path, root: Option<&Path>) -> Load<Schema> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::new("expected description directory"))?;
    let root = root
        .unwrap_or(dir)
        .canonicalize()
        .map_err(|_| Error::new("cannot resolve layout root"))?;
    if !path.starts_with(&root) {
        return Err(Error::new("entry outside schema root"));
    }
    compile(s, |name| {
        let file = dir.join(format!("{name}.prism"));
        let file = file
            .canonicalize()
            .map_err(|_| Error::new("cannot resolve import").file(&file))?;
        if !file.starts_with(&root) {
            return Err(Error::new("layout import escapes schema root").file(&file));
        }
        read(&file)
    })
}

pub(crate) fn from_text(s: &str) -> Load<Schema> {
    compile(s, |_| {
        Err(Error::new("imports need a description directory"))
    })
}

fn compile(src: &str, mut module: impl FnMut(&str) -> Load<String>) -> Load<Schema> {
    let mut body = lines(src);
    let (line, header) = body.next().ok_or_else(|| Error::new("empty layout"))?;
    let name = header
        .strip_prefix("layout ")
        .and_then(|s| s.strip_suffix('{'))
        .map(str::trim)
        .filter(|s| s.len() <= 96 && s.split('-').all(ident))
        .ok_or_else(|| Error::new("expected layout format-id {").at(line, 1))?;
    let mut imports = vec![];
    let mut used = BTreeSet::from([name]);
    let mut header = true;
    for (line, s) in body {
        let (word, rest) = s.split_once(char::is_whitespace).unwrap_or((s, ""));
        if word != "import" {
            header = false;
            continue;
        }
        let id = rest.trim();
        if !header {
            return Err(
                Error::new("imports must immediately follow the layout declaration").at(line, 1),
            );
        }
        if !ident(id) || id.len() > 96 || !used.insert(id) || used.len() > 64 {
            return Err(Error::new("invalid, repeated or excessive rule import").at(line, 1));
        }
        imports.push(id.to_owned());
    }
    let mut compiler = Compiler::new();
    compiler.module(0, src)?;
    let mut modules = vec![Module {
        id: name.into(),
        sha256: format!("{:x}", Sha256::digest(src)),
        imports: imports.clone(),
    }];
    let mut size = src.len();
    for id in imports {
        let code = module(&id)?;
        size += code.len();
        if size > MAX_SOURCE {
            return Err(Error::new("layout closure limit exceeded"));
        }
        compiler
            .module(modules.len() as u8, &code)
            .map_err(|e| e.file(format!("{id}.prism")))?;
        modules.push(Module {
            id,
            sha256: format!("{:x}", Sha256::digest(&code)),
            imports: vec![],
        });
    }
    let Layout { bytes, notes } = compiler.finish(&modules)?;
    let exact = if modules.len() == 1 {
        modules[0].sha256.clone()
    } else {
        let mut hash = Sha256::new();
        hash_part(&mut hash, b"prism.layout.1");
        for m in &modules {
            hash_part(&mut hash, m.id.as_bytes());
            hash_part(&mut hash, m.sha256.as_bytes());
        }
        format!("{:x}", hash.finalize())
    };
    let manifest = Manifest {
        version: 1,
        dialect: "prism",
        entry: name.into(),
        modules,
        exact: exact.clone(),
        normalized: exact.clone(),
        compatible: exact,
        rules: vec![],
        omitted: BTreeSet::new(),
    };
    Ok(Schema {
        layout: Some(Layout { bytes, notes }),
        defs: BTreeMap::new(),
        entry: name.into(),
        manifest,
        rules: vec![],
        expansion: Default::default(),
    })
}
