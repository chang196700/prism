//! Common read-only IR. Both frontends lower field declarations into these nodes.
use crate::{
    Error, Load,
    expr::{Expr, ident, integer},
    yaml::{Item, Value},
};
use prism_core::Endian;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub enum Choice<T> {
    Fixed(T),
    Switch {
        selector: Expr,
        arms: Vec<(Expr, T)>,
        otherwise: Option<T>,
    },
}
impl<T> Choice<T> {
    pub fn possibilities(&self) -> Vec<&T> {
        match self {
            Self::Fixed(t) => vec![t],
            Self::Switch {
                arms, otherwise, ..
            } => arms.iter().map(|(_, t)| t).chain(otherwise).collect(),
        }
    }
    fn new(y: &Item, parse: fn(&str) -> Load<T>) -> Load<Self> {
        if let Ok(text) = y.scalar() {
            return parse(text)
                .map(Self::Fixed)
                .map_err(|e| e.at(y.line, y.column));
        }
        y.allow(&["switch-on", "cases"])?;
        let selector = expression(y.required("switch-on")?)?;
        let mut arms = vec![];
        let mut otherwise = None;
        for (k, v) in y.required("cases")?.map()? {
            let t = parse(v.scalar()?).map_err(|e| e.at(v.line, v.column))?;
            if k == "_" {
                otherwise = Some(t)
            } else {
                arms.push((Expr::parse(k).map_err(|e| e.at(v.line, v.column))?, t))
            }
        }
        Ok(Self::Switch {
            selector,
            arms,
            otherwise,
        })
    }
}
#[derive(Debug)]
pub enum Ty {
    Bytes,
    Text,
    Strz,
    Bits(u8, Option<bool>),
    Number {
        n: u8,
        signed: bool,
        float: bool,
        endian: Option<Endian>,
    },
    User(String, Vec<Expr>),
}
impl Ty {
    pub fn parse(text: &str) -> Load<Self> {
        let ty = match text {
            "str" => Self::Text,
            "strz" => Self::Strz,
            t if t.starts_with('b') && t.as_bytes().get(1).is_some_and(u8::is_ascii_digit) => {
                let (n, order) = order_suffix(t);
                let bits = n[1..]
                    .parse::<u8>()
                    .ok()
                    .filter(|v| (1..=64).contains(v))
                    .ok_or_else(|| Error::new("bit width must be 1 to 64"))?;
                Self::Bits(bits, order.map(|e| e == Endian::Little))
            }
            t if matches!(t.as_bytes().first(), Some(b'u' | b's' | b'f'))
                && t.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
                && t.len() <= 4 =>
            {
                let (number, endian) = order_suffix(t);
                let n = number[1..]
                    .parse::<u8>()
                    .map_err(|_| Error::new("invalid number type"))?;
                let float = number.starts_with('f');
                if !matches!(n, 1 | 2 | 4 | 8) || (float && n < 4) {
                    return Err(Error::new("bad numeric width"));
                }
                Self::Number {
                    n,
                    signed: number.starts_with('s'),
                    float,
                    endian,
                }
            }
            s => {
                let (name, args) = if let Some((name, args)) = s.split_once('(') {
                    let arg = args
                        .strip_suffix(')')
                        .ok_or_else(|| Error::new("missing ')' in type"))?;
                    (
                        name,
                        arg.split(',').map(Expr::parse).collect::<Load<Vec<_>>>()?,
                    )
                } else {
                    (s, vec![])
                };
                if !name.split("::").all(ident) {
                    return Err(Error::new(format!("invalid type name '{s}'")));
                }
                Self::User(name.to_owned(), args)
            }
        };
        Ok(ty)
    }
}
fn order_suffix(t: &str) -> (&str, Option<Endian>) {
    if let Some(prefix) = t.strip_suffix("le") {
        (prefix, Some(Endian::Little))
    } else if let Some(prefix) = t.strip_suffix("be") {
        (prefix, Some(Endian::Big))
    } else {
        (t, None)
    }
}
pub fn endian(s: &str) -> Load<Endian> {
    match s {
        "le" => Ok(Endian::Little),
        "be" => Ok(Endian::Big),
        _ => Err(Error::new("expected le or be")),
    }
}
#[derive(Debug)]
pub enum Repetition {
    Count(Expr),
    Eos,
    Until(Expr),
}
#[derive(Debug)]
pub enum Test {
    Equals(Expr),
    Min(Expr),
    Max(Expr),
    OneOf(Vec<Expr>),
    Known,
    Predicate(Expr),
}
#[derive(Debug)]
pub struct Attr {
    pub name: String,
    pub ty: Choice<Ty>,
    pub size: Option<Expr>,
    pub eos: bool,
    pub condition: Option<Expr>,
    pub repeat: Option<Repetition>,
    pub pos: Option<Expr>,
    pub io: Option<Expr>,
    pub parent: Option<Expr>,
    pub value: Option<Expr>,
    pub contents: Option<Vec<u8>>,
    pub encoding: String,
    pub terminator: Option<u8>,
    pub eos_error: bool,
    pub zlib: bool,
    pub enumeration: Option<String>,
    pub checks: Vec<Test>,
    pub line: usize,
    pub column: usize,
}
impl Attr {
    pub fn new(name: String, line: usize) -> Self {
        Self {
            name,
            line,
            column: 1,
            ty: Choice::Fixed(Ty::Bytes),
            size: None,
            eos: false,
            condition: None,
            repeat: None,
            pos: None,
            io: None,
            parent: None,
            value: None,
            contents: None,
            encoding: "UTF-8".into(),
            terminator: None,
            eos_error: true,
            zlib: false,
            enumeration: None,
            checks: vec![],
        }
    }
    fn parse(name: String, y: &Item, encoding: &str) -> Load<Self> {
        y.allow(&[
            "id",
            "type",
            "size",
            "size-eos",
            "if",
            "repeat",
            "repeat-expr",
            "repeat-until",
            "pos",
            "io",
            "parent",
            "value",
            "contents",
            "encoding",
            "terminator",
            "eos-error",
            "process",
            "enum",
            "valid",
        ])?;
        let mut a = Self::new(name, y.line);
        a.column = y.column;
        if let Some(t) = y.get("type") {
            a.ty = Choice::new(t, Ty::parse)?;
        }
        let expr = |key: &str| y.get(key).map(expression).transpose();
        a.size = expr("size")?;
        a.eos = y.flag("size-eos", false)?;
        if a.size.is_some() && a.eos {
            return Err(y.error("size and size-eos are exclusive"));
        }
        a.condition = expr("if")?;
        a.pos = expr("pos")?;
        a.io = expr("io")?;
        a.parent = expr("parent")?;
        a.value = expr("value")?;
        a.enumeration = y.text("enum")?.map(String::from);
        a.repeat = match y.text("repeat")? {
            Some("expr") => Some(Repetition::Count(expression(y.required("repeat-expr")?)?)),
            Some("until") => Some(Repetition::Until(expression(y.required("repeat-until")?)?)),
            Some("eos") => Some(Repetition::Eos),
            Some(_) => return Err(y.error("unknown repeat mode")),
            None => None,
        };
        if let Some(c) = y.get("contents") {
            let mut data = vec![];
            if let Ok(s) = c.scalar() {
                data.extend_from_slice(s.as_bytes())
            } else {
                for x in c.seq()? {
                    let s = x.scalar()?;
                    if let Some(n) = integer(s) {
                        data.push(
                            u8::try_from(n).map_err(|_| x.error("expected byte in contents"))?,
                        )
                    } else {
                        data.extend_from_slice(s.as_bytes())
                    }
                }
            }
            if a.size.is_none() {
                a.size = Some(Expr::literal(data.len() as u64))
            }
            a.contents = Some(data);
        }
        a.zlib = match y.text("process")? {
            Some("zlib") => true,
            None => false,
            Some(p) => return Err(y.error(format!("unsupported process '{p}'"))),
        };
        a.encoding = y.text("encoding")?.unwrap_or(encoding).to_ascii_uppercase();
        if !matches!(
            a.encoding.as_str(),
            "UTF-8" | "UTF-16BE" | "UTF-16LE" | "ASCII" | "ISO-8859-1"
        ) {
            return Err(y.error(format!("unsupported encoding {}", a.encoding)));
        }
        a.terminator = y
            .text("terminator")?
            .map(|t| {
                integer(t)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| y.error("terminator must be a byte"))
            })
            .transpose()?;
        a.eos_error = y.flag("eos-error", true)?;
        if let Some(v) = y.get("valid") {
            if v.scalar().is_ok() {
                a.checks.push(Test::Equals(expression(v)?))
            } else {
                for (k, item) in v.map()? {
                    a.checks.push(match k.as_str() {
                        "any-of" => {
                            Test::OneOf(item.seq()?.iter().map(expression).collect::<Load<_>>()?)
                        }
                        "expr" => Test::Predicate(expression(item)?),
                        "eq" => Test::Equals(expression(item)?),
                        "min" => Test::Min(expression(item)?),
                        "max" => Test::Max(expression(item)?),
                        "in-enum" if item.scalar()? == "true" => Test::Known,
                        _ => return Err(item.error(format!("unsupported validation '{k}'"))),
                    });
                }
            }
        }
        if a.value.is_some()
            && (y.get("type").is_some()
                || a.repeat.is_some()
                || a.size.is_some()
                || a.pos.is_some()
                || a.zlib)
        {
            return Err(y.error("computed values cannot consume input"));
        }
        if matches!(a.ty, Choice::Fixed(Ty::Bytes | Ty::Text))
            && a.value.is_none()
            && !a.eos
            && a.size.is_none()
            && a.terminator.is_none()
        {
            return Err(y.error("raw data requires size, size-eos or terminator"));
        }
        Ok(a)
    }
}
fn expression(y: &Item) -> Load<Expr> {
    Expr::parse(y.scalar()?).map_err(|e| e.at(y.line, y.column))
}
#[derive(Debug, Default)]
pub struct Enumeration {
    pub names: BTreeMap<String, i128>,
    pub values: BTreeMap<i128, String>,
}
#[derive(Debug, Default)]
pub struct Def {
    pub name: String,
    pub endian: Option<Choice<Endian>>,
    pub lsb: bool,
    pub params: Vec<String>,
    pub seq: Vec<Attr>,
    pub instances: Vec<Attr>,
    pub(crate) instance_index: BTreeMap<String, usize>,
    pub enums: BTreeMap<String, Enumeration>,
}
impl Def {
    pub fn instance(&self, k: &str) -> Option<&Attr> {
        self.instances.get(*self.instance_index.get(k)?)
    }
    pub fn fixed_size<'a>(
        &'a self,
        defs: &'a Types,
        known: &mut BTreeMap<&'a str, Option<u64>>,
        depth: u8,
    ) -> Option<u64> {
        if depth > 32 {
            return None;
        }
        if let Some(size) = known.get(self.name.as_str()) {
            return *size;
        }
        // The provisional None breaks cycles before following embedded types.
        known.insert(&self.name, None);
        let mut bytes = 0u64;
        for a in &self.seq {
            let n = if let Some(size) = &a.size {
                size.integer()?
            } else if let Choice::Fixed(Ty::Number { n, .. }) = a.ty {
                u64::from(n)
            } else if let Choice::Fixed(Ty::User(name, _)) = &a.ty {
                resolve(defs, &self.name, name)?.fixed_size(defs, known, depth + 1)?
            } else {
                return None;
            };
            if n != 0 && (a.condition.is_some() || a.repeat.is_some()) {
                return None;
            }
            bytes = bytes.checked_add(n)?;
        }
        known.insert(&self.name, Some(bytes));
        Some(bytes)
    }
}
pub type Types = BTreeMap<String, Def>;
pub fn resolve<'a>(defs: &'a Types, scope: &str, name: &str) -> Option<&'a Def> {
    let mut scope = scope;
    loop {
        if let Some(def) = defs.get(&format!("{scope}::{name}")) {
            return Some(def);
        }
        let Some((outer, _)) = scope.rsplit_once("::") else {
            break;
        };
        scope = outer;
    }
    defs.get(name)
}
pub fn enumeration<'a>(defs: &'a Types, scope: &str, name: &str) -> Option<&'a Enumeration> {
    let mut scope = scope;
    loop {
        if let Some(e) = defs.get(scope)?.enums.get(name) {
            return Some(e);
        }
        scope = scope.rsplit_once("::")?.0;
    }
}
pub fn compile(defs: &mut Types, name: String, y: &Item, encoding: &str, lsb: bool) -> Load<()> {
    y.allow(&["meta", "types", "enums", "seq", "instances", "params"])?;
    if defs.len() >= 2048 || name.len() > 1024 {
        return Err(y.error("schema type limit"));
    }
    if !name.split("::").all(ident) || defs.contains_key(&name) {
        return Err(y.error(format!("invalid or duplicate type '{name}'")));
    }
    let mut def = Def {
        name: name.clone(),
        lsb,
        ..Def::default()
    };
    let mut encoding = encoding;
    if let Some(m) = y.get("meta") {
        m.allow(&[
            "id",
            "endian",
            "bit-endian",
            "encoding",
            "imports",
            "ks-version",
            "title",
            "license",
            "xref",
            "file-extension",
            "application",
            "tags",
            "ks-debug",
            "ks-opaque-types",
            "ks-zero-copy-substream",
        ])?;
        def.endian = m
            .get("endian")
            .map(|v| Choice::new(v, endian))
            .transpose()?;
        def.lsb = m
            .text("bit-endian")?
            .map(endian)
            .transpose()?
            .map_or(lsb, |e| e == Endian::Little);
        encoding = m.text("encoding")?.unwrap_or(encoding);
    }
    if let Some(params) = y.get("params") {
        for p in params.seq()? {
            p.allow(&["id", "type", "enum"])?;
            def.params.push(p.required("id")?.scalar()?.to_owned());
        }
    }
    let mut used = BTreeSet::new();
    for p in &def.params {
        if !ident(p) || !used.insert(p.clone()) {
            return Err(y.error("invalid or duplicate parameter"));
        }
    }
    if let Some(seq) = y.get("seq") {
        for (i, f) in seq.seq()?.iter().enumerate() {
            let id = f
                .text("id")?
                .map_or_else(|| format!("_unnamed{i}"), String::from);
            if !ident(&id) || !used.insert(id.clone()) {
                return Err(f.error(format!("invalid or duplicate field '{id}'")));
            }
            def.seq.push(Attr::parse(id, f, encoding)?)
        }
    }
    if let Some(instances) = y.get("instances") {
        for (k, v) in instances.map()? {
            if !ident(k) || !used.insert(k.clone()) {
                return Err(v.error(format!("invalid or duplicate instance '{k}'")));
            }
            def.instance_index.insert(k.clone(), def.instances.len());
            def.instances.push(Attr::parse(k.clone(), v, encoding)?)
        }
    }
    if let Some(enums) = y.get("enums") {
        for (key, e) in enums.map()? {
            let mut vals = Enumeration::default();
            for (n, v) in e.map()? {
                let num = integer(n).ok_or_else(|| v.error(format!("invalid enum value {n}")))?;
                let id = if let Value::Text(s) = &v.value {
                    s.as_str()
                } else {
                    v.required("id")?.scalar()?
                };
                if vals.names.insert(id.to_owned(), num).is_some()
                    || vals.values.insert(num, id.to_owned()).is_some()
                {
                    return Err(v.error(format!("duplicate enum member {id}")));
                }
            }
            def.enums.insert(key.to_owned(), vals);
        }
    }
    let lsb = def.lsb;
    defs.insert(name.clone(), def);
    if let Some(types) = y.get("types") {
        for (k, t) in types.map()? {
            compile(defs, format!("{name}::{k}"), t, encoding, lsb)?
        }
    }
    Ok(())
}
pub fn validate(defs: &Types) -> Load<()> {
    for def in defs.values() {
        for a in def.seq.iter().chain(&def.instances) {
            let fail =
                |s: String| Error::new(format!("{}.{}: {s}", def.name, a.name)).at(a.line, 1);
            if let Some(k) = &a.enumeration
                && enumeration(defs, &def.name, k).is_none()
            {
                return Err(fail(format!("unknown enum {k}")));
            }
            for ty in a.ty.possibilities() {
                if let Ty::User(k, args) = ty {
                    let nested = resolve(defs, &def.name, k)
                        .ok_or_else(|| fail(format!("unknown type {k}")))?;
                    if args.len() != nested.params.len() {
                        return Err(fail(format!("wrong number of parameters for {k}")));
                    }
                }
            }
        }
    }
    Ok(())
}
