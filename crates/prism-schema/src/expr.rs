//! Bounded expression compiler. Branches compile to forward jumps, so an
//! expression cannot loop or evaluate the unused arm of a conditional.
use crate::{Error, Load};

#[derive(Debug)]
pub(crate) enum Op {
    Integer(i128),
    Float(f64),
    Str(String),
    Name(String),
    Member(String),
    Index,
    Method(String, usize),
    Call(String, usize),
    Cast(String),
    Unary(String),
    Binary(String),
    Guard(bool, usize),
    Branch(usize),
    Jump(usize),
}
#[derive(Debug)]
pub(crate) struct Expr(pub Vec<Op>);
impl Expr {
    pub fn parse(s: &str) -> Load<Self> {
        Self::compile(s, false)
    }
    pub fn layout(s: &str) -> Load<Self> {
        Self::compile(s, true)
    }
    fn compile(s: &str, layout: bool) -> Load<Self> {
        let mut p = Compiler {
            layout,
            tokens: lex(s)?,
            i: 0,
            ops: Vec::new(),
        };
        p.parse(0, 0)?;
        if p.i != p.tokens.len() {
            return Err(Error::new(format!(
                "unexpected '{}' in expression {s}",
                p.peek()
            )));
        }
        Ok(Self(p.ops))
    }
    pub fn literal(n: u64) -> Self {
        Self(vec![Op::Integer(n as i128)])
    }
    pub fn integer(&self) -> Option<u64> {
        if let [Op::Integer(i)] = self.0.as_slice() {
            u64::try_from(*i).ok()
        } else {
            None
        }
    }
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().filter_map(|op| match op {
            Op::Name(k) => Some(k.as_str()),
            _ => None,
        })
    }
}
pub(crate) fn integer(s: &str) -> Option<i128> {
    let s = s.replace('_', "");
    if let Some(s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i128::from_str_radix(s, 16).ok()
    } else if let Some(s) = s.strip_prefix("0b") {
        i128::from_str_radix(s, 2).ok()
    } else if let Some(s) = s.strip_prefix("0o") {
        i128::from_str_radix(s, 8).ok()
    } else {
        s.parse().ok()
    }
}
pub(crate) fn ident(s: &str) -> bool {
    s.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn lex(mut rest: &str) -> Load<Vec<&str>> {
    if rest.len() > 16384 {
        return Err(Error::new("expression over 16 KiB"));
    }
    let mut tokens = vec![];
    while !rest.trim_start().is_empty() {
        rest = rest.trim_start();
        let bytes = rest.as_bytes();
        let n = match bytes[0] {
            q @ (b'\'' | b'"') => {
                let mut i = 1;
                while i < bytes.len() && bytes[i] != q {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                if i >= bytes.len() {
                    return Err(Error::new("unclosed string literal"));
                }
                i + 1
            }
            b'0'..=b'9' => bytes
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
                .count(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => bytes
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_')
                .count(),
            _ if matches!(
                bytes.get(..2),
                Some(b"::" | b"==" | b"!=" | b">=" | b"<=" | b"<<" | b">>" | b"&&" | b"||")
            ) =>
            {
                2
            }
            b if b"[](),.+-*/%<>&|^~?!:".contains(&b) => 1,
            _ => {
                return Err(Error::new(format!(
                    "unrecognized expression token in {rest}"
                )));
            }
        };
        tokens.push(&rest[..n]);
        rest = &rest[n..];
        if tokens.len() > 512 {
            return Err(Error::new("expression token limit"));
        }
    }
    Ok(tokens)
}
fn precedence(token: &str) -> u8 {
    match token {
        "?" => 1,
        "or" | "||" => 2,
        "and" | "&&" => 3,
        "==" | "!=" | "<" | "<=" | ">" | ">=" => 4,
        "|" => 5,
        "^" => 6,
        "&" => 7,
        "<<" | ">>" => 8,
        "+" | "-" => 9,
        "*" | "/" | "%" => 10,
        _ => 0,
    }
}
struct Compiler<'a> {
    layout: bool,
    tokens: Vec<&'a str>,
    i: usize,
    ops: Vec<Op>,
}
impl<'a> Compiler<'a> {
    fn peek(&self) -> &'a str {
        self.tokens.get(self.i).copied().unwrap_or("")
    }
    fn consume(&mut self, t: &str) -> bool {
        if self.peek() == t {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn require(&mut self, t: &str) -> Load<()> {
        if self.consume(t) {
            Ok(())
        } else {
            Err(Error::new(format!(
                "expected '{t}', found '{}'",
                self.peek()
            )))
        }
    }
    fn name(&mut self) -> Load<String> {
        let mut n = String::new();
        loop {
            let t = self.peek();
            if !ident(t) {
                return Err(Error::new(format!("expected identifier, got '{t}'")));
            }
            self.i += 1;
            n.push_str(t);
            if !self.consume("::") {
                return Ok(n);
            }
            n.push_str("::")
        }
    }
    fn args(&mut self, depth: u8) -> Load<usize> {
        let mut count = 0;
        if !self.consume(")") {
            loop {
                self.parse(0, depth + 1)?;
                count += 1;
                if self.consume(")") {
                    break;
                }
                self.require(",")?;
            }
        }
        Ok(count)
    }
    fn parse(&mut self, min: u8, depth: u8) -> Load<()> {
        if depth > 40 {
            return Err(Error::new("expression nesting limit"));
        }
        let t = self.peek();
        match t {
            "" => return Err(Error::new("incomplete expression")),
            "(" => {
                self.i += 1;
                self.parse(0, depth + 1)?;
                self.require(")")?;
            }
            "-" | "+" | "~" | "!" | "not" => {
                self.i += 1;
                self.parse(if t == "not" { 4 } else { 11 }, depth + 1)?;
                self.ops.push(Op::Unary(t.into()))
            }
            _ if t.starts_with(['\'', '"']) => {
                self.i += 1;
                let mut s = String::new();
                let mut chars = t[1..t.len() - 1].chars();
                while let Some(c) = chars.next() {
                    if c != '\\' {
                        s.push(c);
                        continue;
                    }
                    let next = chars.next().ok_or_else(|| Error::new("bad escape"))?;
                    s.push(match next {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '0' => '\0',
                        other => other,
                    });
                }
                self.ops.push(Op::Str(s));
            }
            _ if t.as_bytes()[0].is_ascii_digit() => {
                self.i += 1;
                if let Some(i) = integer(t) {
                    self.ops.push(Op::Integer(i))
                } else if (t.contains('.') || t.contains(['e', 'E']))
                    && let Ok(f) = t.parse::<f64>()
                {
                    self.ops.push(Op::Float(f))
                } else {
                    return Err(Error::new(format!("invalid number '{t}'")));
                }
            }
            _ => {
                let name = self.name()?;
                if self.consume("(") {
                    let count = self.args(depth)?;
                    if self.layout {
                        self.ops.push(Op::Call(name, count))
                    } else if matches!(name.as_str(), "byte_len" | "len") && count == 1 {
                        self.ops.push(Op::Member(name))
                    } else {
                        return Err(Error::new(format!("unsupported function {name}")));
                    }
                } else {
                    self.ops.push(Op::Name(name))
                }
            }
        }
        loop {
            if self.consume("[") {
                self.parse(0, depth + 1)?;
                self.require("]")?;
                self.ops.push(Op::Index);
                continue;
            }
            if self.consume(".") {
                let key = self.name()?;
                if key == "as" && self.consume("<") {
                    let ty = self.name()?;
                    self.require(">")?;
                    self.ops.push(Op::Cast(ty))
                } else if self.consume("(") {
                    let count = self.args(depth)?;
                    if !matches!((key.as_str(), count), ("substring", 2) | ("to_s", 1)) {
                        return Err(Error::new(format!("unsupported method {key}")));
                    }
                    self.ops.push(Op::Method(key, count));
                } else {
                    self.ops.push(Op::Member(key))
                }
                continue;
            }
            let op = self.peek();
            let prec = precedence(op);
            if prec == 0 || prec < min {
                break;
            }
            self.i += 1;
            match op {
                "?" => {
                    let start = self.ops.len();
                    self.ops.push(Op::Branch(0));
                    self.parse(0, depth + 1)?;
                    self.require(":")?;
                    let middle = self.ops.len();
                    self.ops.push(Op::Jump(0));
                    self.ops[start] = Op::Branch(middle + 1);
                    self.parse(1, depth + 1)?;
                    self.ops[middle] = Op::Jump(self.ops.len());
                    // The result type is shared by both arms, even on the integer
                    // arm of a floating-point ternary such as PNG's frame delay.
                    if matches!(&self.ops[start + 1..middle], [Op::Float(_)])
                        || matches!(&self.ops[middle + 1..], [Op::Float(_)])
                    {
                        self.ops.push(Op::Cast("f8".into()));
                    }
                }
                "and" | "or" | "&&" | "||" => {
                    let start = self.ops.len();
                    self.ops.push(Op::Jump(0));
                    self.parse(prec + 1, depth + 1)?;
                    self.ops[start] = Op::Guard(matches!(op, "or" | "||"), self.ops.len())
                }
                _ => {
                    self.parse(prec + 1, depth + 1)?;
                    self.ops.push(Op::Binary(op.into()))
                }
            }
        }
        Ok(())
    }
}
