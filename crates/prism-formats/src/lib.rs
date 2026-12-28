//! A feature-selected catalog of compiled descriptions. All entries are data
//! interpreted by prism-layout. This target crate needs neither std nor alloc.
#![no_std]
#![forbid(unsafe_code)]

use prism_core::{Capabilities, Context, Evidence, Parser, Result};
use prism_layout::{Parameters, Program};

#[derive(Clone, Copy, Debug)]
pub struct Descriptor {
    pub id: &'static str,
    /// Direct C v1 ID. Entries without a number are still available by name.
    pub number: Option<u32>,
    pub version: &'static str,
    pub description: &'static str,
    pub exact: &'static str,
    pub ksy: Option<&'static str>,
    aliases: &'static str,
    names: &'static str,
    hashes: &'static str,
    program: &'static [u8],
}
impl Descriptor {
    pub fn aliases(&self) -> impl Iterator<Item = &'static str> {
        self.aliases.split('|').filter(|s| !s.is_empty())
    }
    /// Module names and SHA-256 hashes in source-location order.
    pub fn modules(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        self.names.split('|').zip(self.hashes.split('|'))
    }
    pub fn bytes(&self) -> &'static [u8] {
        self.program
    }
    pub fn with_parameters<'a>(&'a self, parameters: Parameters<'a>) -> Configured<'a> {
        Configured {
            descriptor: self,
            parameters,
        }
    }
    fn layout(&self) -> Program<'static> {
        Program::from_rom(self.program)
    }
}
impl Parser for Descriptor {
    fn id(&self) -> &str {
        self.id
    }
    fn capabilities(&self) -> Capabilities {
        self.layout().capabilities()
    }
    fn probe(&self, prefix: &[u8], size: u64) -> Option<Evidence<'_>> {
        self.layout().probe(prefix, size)
    }
    fn parse(&self, c: &mut Context<'_>) -> Result<()> {
        self.layout().read(c, &[])
    }
}

/// Supply named parameters declared by the description, without allocating.
pub struct Configured<'a> {
    descriptor: &'a Descriptor,
    parameters: Parameters<'a>,
}
impl Parser for Configured<'_> {
    fn id(&self) -> &str {
        self.descriptor.id
    }
    fn capabilities(&self) -> Capabilities {
        self.descriptor.capabilities()
    }
    fn probe(&self, prefix: &[u8], size: u64) -> Option<Evidence<'_>> {
        self.descriptor.probe(prefix, size)
    }
    fn parse(&self, c: &mut Context<'_>) -> Result<()> {
        self.descriptor.layout().read(c, self.parameters)
    }
}

pub fn find(id: &str) -> Option<&'static Descriptor> {
    EMBEDDED
        .iter()
        .find(|d| d.id == id || d.aliases().any(|a| a == id))
}
pub fn by_number(number: u32) -> Option<&'static Descriptor> {
    EMBEDDED.iter().find(|d| d.number == Some(number))
}

// Checked during const evaluation. No runtime catalog parser, filesystem
// access, or lazy global initialization is involved.
struct Data(&'static [u8]);
impl Data {
    const fn next(&mut self) -> u8 {
        let (b, rest) = self.0.split_at(1);
        self.0 = rest;
        b[0]
    }
    const fn count(&mut self) -> usize {
        u32::from_le_bytes([self.next(), self.next(), self.next(), self.next()]) as usize
    }
    const fn blob(&mut self) -> &'static [u8] {
        let n = self.count();
        let (data, rest) = self.0.split_at(n);
        self.0 = rest;
        data
    }
    const fn text(&mut self) -> &'static str {
        match core::str::from_utf8(self.blob()) {
            Ok(s) => s,
            Err(_) => panic!("invalid catalog text"),
        }
    }
}
const DATA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/catalog.bin"));
const fn catalog<const N: usize>() -> [Descriptor; N] {
    let mut src = Data(DATA);
    assert!(src.count() == N);
    let mut items = [Descriptor {
        id: "",
        number: None,
        version: "",
        description: "",
        exact: "",
        ksy: None,
        aliases: "",
        names: "",
        hashes: "",
        program: &[],
    }; N];
    let mut i = 0;
    while i < N {
        items[i] = Descriptor {
            number: match src.next() {
                0 => None,
                n => Some(n as u32),
            },
            id: src.text(),
            version: src.text(),
            aliases: src.text(),
            description: src.text(),
            exact: src.text(),
            names: src.text(),
            hashes: src.text(),
            ksy: {
                let s = src.text();
                if s.is_empty() { None } else { Some(s) }
            },
            program: src.blob(),
        };
        i += 1;
    }
    assert!(src.0.is_empty());
    items
}
pub static EMBEDDED: &[Descriptor] = &catalog::<{ Data(DATA).count() }>();

#[cfg(feature = "ksy-data")]
mod ksy {
    use super::Data;
    const DATA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ksy.bin"));
    const fn files<const N: usize>() -> [(&'static str, &'static str); N] {
        let mut src = Data(DATA);
        assert!(src.count() == N);
        let mut items = [("", ""); N];
        let mut i = 0;
        while i < N {
            items[i] = (src.text(), src.text());
            i += 1;
        }
        assert!(src.0.is_empty());
        items
    }
    pub static KSY_FILES: &[(&str, &str)] = &files::<{ Data(DATA).count() }>();
}
#[cfg(feature = "ksy-data")]
pub use ksy::KSY_FILES;
