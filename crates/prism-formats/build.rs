//! Cross-compile descriptions on the build host. Only portable data blobs
//! cross the host/target boundary. No generated Rust or native dispatch.
use prism_schema::Schema;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Component, Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u32,
    format: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    number: Option<u8>,
    version: String,
    group: Option<String>,
    description: String,
    ksy: Option<String>,
    sample: Option<String>,
}

fn enabled(feature: &str) -> bool {
    env::var_os(format!(
        "CARGO_FEATURE_{}",
        feature.to_ascii_uppercase().replace('-', "_")
    ))
    .is_some()
}

fn file(root: &Path, name: &str) -> PathBuf {
    assert!(
        !name.is_empty()
            && Path::new(name)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "invalid catalog path {name}"
    );
    let file = root
        .join(name)
        .canonicalize()
        .unwrap_or_else(|e| panic!("cannot open {name}: {e}"));
    assert!(
        file.starts_with(root) && file.is_file(),
        "file outside catalog root: {name}"
    );
    file
}

fn put(out: &mut Vec<u8>, data: impl AsRef<[u8]>) {
    let bytes = data.as_ref();
    out.extend(
        u32::try_from(bytes.len())
            .expect("catalog item too large")
            .to_le_bytes(),
    );
    out.extend(bytes);
}

fn main() {
    // Cargo may reuse this build script across checkouts sharing a target
    // directory. Resolve the catalog relative to the current invocation.
    let base = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("../..")
        .canonicalize()
        .unwrap();
    let dir = base.join("formats");
    println!("cargo:rerun-if-changed={}", dir.display());
    let catalog: Catalog = toml::from_str(&fs::read_to_string(dir.join("manifest.toml")).unwrap())
        .expect("invalid format manifest");
    assert_eq!(catalog.version, 1, "unsupported catalog version");
    let mut keys = BTreeSet::new();
    let mut numbers = BTreeSet::new();
    let mut count = 0u32;
    let mut data = vec![0u8; 4];
    let mut cases = Vec::new();
    let mut sources = BTreeMap::new();
    for entry in catalog.format {
        let id = &entry.id;
        for key in std::iter::once(id).chain(&entry.aliases) {
            assert!(
                !key.is_empty()
                    && key.len() <= 96
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    && keys.insert(key.clone()),
                "invalid or duplicate catalog name {key}"
            );
        }
        if let Some(number) = entry.number {
            assert!(
                (1..32).contains(&number) && number != 7 && numbers.insert(number),
                "invalid or duplicate C ABI number for {id}"
            );
        }
        assert!(
            !entry.version.is_empty() && !entry.version.chars().any(char::is_control),
            "invalid description version for {id}"
        );
        if !enabled("all") && !entry.group.as_deref().is_some_and(enabled) {
            continue;
        }
        let schema = Schema::load_in(file(&dir, &entry.description), &dir)
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let manifest = schema.manifest();
        assert_eq!(&manifest.entry, id, "manifest and description ID disagree");
        let program = schema
            .layout_bytes()
            .expect("the embedded catalog requires a portable layout");
        let mut ksy = "";
        if enabled("ksy-data")
            && let Some(path) = &entry.ksy
        {
            let root = dir.join("ksy");
            let group = Schema::package_ksy(file(&root, path), &root)
                .unwrap_or_else(|e| panic!("{path}: {e}"));
            sources.extend(group);
            ksy = path;
        }
        count += 1;
        data.push(entry.number.unwrap_or(0));
        put(&mut data, id);
        put(&mut data, &entry.version);
        put(&mut data, entry.aliases.join("|"));
        put(&mut data, &entry.description);
        put(&mut data, &manifest.exact);
        put(
            &mut data,
            manifest
                .modules
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>()
                .join("|"),
        );
        put(
            &mut data,
            manifest
                .modules
                .iter()
                .map(|m| m.sha256.as_str())
                .collect::<Vec<_>>()
                .join("|"),
        );
        put(&mut data, ksy);
        put(&mut data, program);

        // Inclusion in a separate test blob keeps example inputs out of libraries.
        if let Some(sample) = entry.sample {
            let path = file(&base.join("samples"), &sample);
            println!("cargo:rerun-if-changed={}", path.display());
            put(&mut cases, fs::read(path).unwrap());
        } else {
            put(&mut cases, [])
        }
    }
    data[..4].copy_from_slice(&count.to_le_bytes());
    let mut bundle = u32::try_from(sources.len())
        .expect("too many bundled modules")
        .to_le_bytes()
        .to_vec();
    for (key, text) in sources {
        put(&mut bundle, key);
        put(&mut bundle, text);
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("catalog.bin"), data).unwrap();
    fs::write(out.join("ksy.bin"), bundle).unwrap();
    fs::write(out.join("samples.bin"), cases).unwrap();
}
