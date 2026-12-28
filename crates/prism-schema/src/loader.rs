use crate::{
    Error, Load, Schema, dsl,
    ir::{self, Types},
    rules::RuleInfo,
    yaml::{self, Item, hash_part},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

pub const MAX_SOURCE: usize = 4 << 20;
#[derive(Debug, Clone, Serialize)]
pub struct Manifest {
    pub version: u32,
    pub dialect: &'static str,
    pub entry: String,
    pub modules: Vec<Module>,
    pub exact: String,
    pub normalized: String,
    pub compatible: String,
    pub rules: Vec<RuleInfo>,
    #[serde(skip)]
    pub(crate) omitted: BTreeSet<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Module {
    pub id: String,
    pub sha256: String,
    pub imports: Vec<String>,
}
fn hash(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
pub fn read(path: &Path) -> Load<String> {
    let fail = |msg: &str| Error::new(msg).file(path);
    if !path.is_file() {
        return Err(fail("expected a regular description file"));
    }
    let mut s = String::new();
    File::open(path)
        .map_err(|_| fail("cannot open schema"))?
        .take((MAX_SOURCE + 1) as u64)
        .read_to_string(&mut s)
        .map_err(|_| fail("expected a UTF-8 description file"))?;
    if s.len() > MAX_SOURCE {
        return Err(fail("schema source exceeds 4 MiB"));
    }
    Ok(s)
}
struct Unit {
    path: PathBuf,
    doc: Item,
    revision: String,
    imports: Vec<String>,
}
impl Unit {
    fn new(src: &str, path: &Path) -> Load<(String, Self)> {
        let doc = yaml::parse(src)?;
        let meta = doc.required("meta")?;
        let name = meta.required("id")?.scalar()?.to_owned();
        if !crate::expr::ident(&name) {
            return Err(meta.error("invalid module ID"));
        }
        let imports = if let Some(seq) = meta.get("imports") {
            seq.seq()?
                .iter()
                .map(|i| i.scalar().map(String::from))
                .collect::<Load<_>>()?
        } else {
            vec![]
        };
        Ok((
            name,
            Self {
                path: path.to_owned(),
                doc,
                revision: hash(src),
                imports,
            },
        ))
    }
}
fn dsl_only(src: &str) -> Load<Schema> {
    if crate::layout::is_layout(src) {
        return crate::layout::from_text(src);
    }
    let def = dsl::compile(src)?;
    let entry = def.name.clone();
    let mut defs = Types::new();
    defs.insert(entry.clone(), def);
    let exact = hash(src);
    let module = Module {
        id: entry.clone(),
        sha256: exact.clone(),
        imports: vec![],
    };
    let manifest = Manifest {
        version: 1,
        dialect: "prism",
        entry: entry.clone(),
        modules: vec![module],
        normalized: exact.clone(),
        compatible: exact.clone(),
        exact,
        rules: vec![],
        omitted: BTreeSet::new(),
    };
    Ok(Schema {
        layout: None,
        defs,
        entry,
        manifest,
        rules: vec![],
        expansion: Default::default(),
    })
}
pub fn memory(src: &str, ksy: bool) -> Load<Schema> {
    if src.len() > MAX_SOURCE {
        return Err(Error::new("schema source exceeds 4 MiB"));
    }
    if !ksy {
        return dsl_only(src);
    }
    let (name, unit) = Unit::new(src, Path::new("<memory>"))?;
    if !unit.imports.is_empty() {
        return Err(Error::new("imports need a file-backed schema root"));
    }
    compile(name.clone(), BTreeMap::from([(name, unit)]))
}
fn canonical(p: &Path) -> Load<PathBuf> {
    p.canonicalize()
        .map_err(|_| Error::new("cannot resolve schema path").file(p))
}
fn import(root: &Path, dir: &Path, k: &str, bundled: bool) -> Load<PathBuf> {
    let rel = k.strip_prefix('/').unwrap_or(k);
    if rel.is_empty()
        || rel.contains(['\\', ':'])
        || Path::new(rel)
            .components()
            .any(|p| !matches!(p, Component::Normal(_)))
    {
        return Err(Error::new("import must stay below the schema root").file(k));
    }
    let mut path = if k.starts_with('/') {
        // The official repository uses /network/name imports even within network/.
        let p = Path::new(rel);
        if p.components().next().map(|c| c.as_os_str()) == root.file_name() {
            root.join(p.components().skip(1).collect::<PathBuf>())
        } else {
            root.join(p)
        }
    } else {
        dir.join(rel)
    };
    if path.extension().is_none() {
        path.set_extension("ksy");
    }
    if path.extension().is_none_or(|e| e != "ksy") {
        return Err(Error::new("imports must be KSY files").file(path));
    }
    if bundled {
        return Ok(path);
    }
    let path = canonical(&path)?;
    if !path.starts_with(root) {
        return Err(Error::new("import escapes the schema root").file(path));
    }
    Ok(path)
}
pub fn load(path: &Path, root: Option<&Path>) -> Load<Schema> {
    let first = canonical(path)?;
    if first.extension().is_some_and(|ext| ext == "prism") {
        let src = read(&first)?;
        if crate::layout::is_layout(&src) {
            return crate::layout::load(&src, &first, root).map_err(|e| e.file(&first));
        }
        return dsl_only(&src).map_err(|e| e.file(&first));
    }
    let root = match root {
        Some(p) => canonical(p)?,
        None => first
            .parent()
            .ok_or_else(|| Error::new("schema parent missing"))?
            .to_owned(),
    };
    if !first.starts_with(&root) {
        return Err(Error::new("entry outside schema root").file(first));
    }
    load_set(first, &root, false, read)
}

/// Collect only the files reached by actual import edges. The public keys
/// use portable relative paths even when the build host uses backslashes.
pub fn package_ksy(path: &Path, root: &Path) -> Load<BTreeMap<String, String>> {
    let root = canonical(root)?;
    let first = canonical(path)?;
    if !first.starts_with(&root) {
        return Err(Error::new("entry outside schema root").file(first));
    }
    let mut files = BTreeMap::new();
    load_set(first, &root, false, |path| {
        let name = path
            .strip_prefix(&root)
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| Error::new("non-portable schema path").file(path))?;
        let src = read(path)?;
        files.insert(name.replace('\\', "/"), src.clone());
        Ok(src)
    })?;
    Ok(files)
}

pub fn bundle(entry: &str, files: &[(&str, &str)]) -> Load<Schema> {
    let mut sources = BTreeMap::new();
    for &(key, text) in files {
        if key.contains(['\\', ':'])
            || key.split('/').any(|s| matches!(s, "" | "." | ".."))
            || !key.ends_with(".ksy")
            || sources.insert(Path::new(key), text).is_some()
        {
            return Err(Error::new("invalid or duplicate KSY bundle key").file(key));
        }
    }
    load_set(entry.into(), Path::new(""), true, |path| {
        let src = sources
            .get(path)
            .ok_or_else(|| Error::new("module not in KSY bundle").file(path))?;
        if src.len() > MAX_SOURCE {
            return Err(Error::new("schema source exceeds 4 MiB").file(path));
        }
        Ok((*src).to_owned())
    })
}

fn load_set(
    first: PathBuf,
    root: &Path,
    bundled: bool,
    mut fetch: impl FnMut(&Path) -> Load<String>,
) -> Load<Schema> {
    let mut units = BTreeMap::new();
    let mut pending = vec![first.clone()];
    let mut seen = BTreeSet::new();
    let mut size = 0;
    let mut entry = String::new();
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let src = fetch(&path)?;
        size += src.len();
        if seen.len() > 64 || size > MAX_SOURCE {
            return Err(Error::new("import closure limit exceeded").file(path));
        }
        let (id, unit) = Unit::new(&src, &path).map_err(|e| e.file(&path))?;
        if path == first {
            entry = id.clone()
        }
        if units.contains_key(&id) {
            return Err(Error::new(format!("duplicate module '{id}'")).file(&path));
        }
        let dir = path
            .parent()
            .ok_or_else(|| Error::new("missing module directory"))?;
        if unit.imports.len() > 128 {
            return Err(Error::new("too many imports").file(path));
        }
        for k in &unit.imports {
            pending.push(import(root, dir, k, bundled)?);
        }
        units.insert(id, unit);
    }
    compile(entry, units)
}
fn compile(entry: String, units: BTreeMap<String, Unit>) -> Load<Schema> {
    let mut defs = Types::new();
    let mut modules = vec![];
    let mut raw = Sha256::new();
    let mut norm = Sha256::new();
    let mut compat = Sha256::new();
    let mut mentioned = BTreeSet::new();
    let mut omitted = BTreeSet::new();
    for u in units.values() {
        u.doc.references(&mut mentioned)
    }
    for digest in [&mut raw, &mut norm, &mut compat] {
        hash_part(digest, b"prism.ksy.1");
        hash_part(digest, entry.as_bytes());
    }
    for (id, u) in &units {
        ir::compile(&mut defs, id.clone(), &u.doc, "UTF-8", false).map_err(|e| e.file(&u.path))?;
        modules.push(Module {
            id: id.clone(),
            sha256: u.revision.clone(),
            imports: u.imports.clone(),
        });
        for digest in [&mut raw, &mut norm, &mut compat] {
            hash_part(digest, id.as_bytes())
        }
        hash_part(&mut raw, u.revision.as_bytes());
        u.doc.canonical(&mut norm, None, false, &mut omitted);
        u.doc
            .canonical(&mut compat, Some(&mentioned), false, &mut omitted);
    }
    ir::validate(&defs).map_err(|e| e.file(&units[&entry].path))?;
    if !defs[&entry].params.is_empty() {
        return Err(Error::new("entry type requires parameters"));
    }
    let manifest = Manifest {
        version: 1,
        dialect: "ksy",
        entry: entry.clone(),
        modules,
        exact: format!("{:x}", raw.finalize()),
        normalized: format!("{:x}", norm.finalize()),
        compatible: format!("{:x}", compat.finalize()),
        rules: vec![],
        omitted,
    };
    let mut result = Schema {
        layout: None,
        defs,
        entry: entry.clone(),
        manifest,
        rules: vec![],
        expansion: Default::default(),
    };
    for (id, u) in &units {
        if let Some(block) = u.doc.get("-prism") {
            if id != &entry {
                return Err(block
                    .error("rule blocks in imports require an explicit entry binding")
                    .file(&u.path));
            }
            result.add_rules(
                &u.path.display().to_string(),
                block.scalar()?,
                block.line.saturating_sub(1),
            )?;
        }
    }
    Ok(result)
}
