//! Compiler for the portable subset of Prism DSL. All producer paths (the
//! build script, SDK and CLI) use this same checked front end.
mod expression;
mod source;
use crate::{Error, Load, expr::ident};
use expression::arguments;
use prism_layout::{Program, op::*};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub(crate) struct Layout {
    pub(crate) bytes: Vec<u8>,
    notes: BTreeMap<(u32, u32), (String, String)>,
}
impl Layout {
    pub(crate) fn program(&self) -> Program<'_> {
        Program::new(&self.bytes)
    }
    pub(crate) fn text(&self, fault: &prism_core::Fault) -> Option<(&str, &str)> {
        if fault.code != "layout.issue" {
            return None;
        }
        let d = fault.definition?;
        self.notes
            .get(&(d.index, d.line))
            .map(|(code, text)| (code.as_str(), text.as_str()))
    }
}
enum Block {
    Entry,
    Rule,
    If {
        skip: Option<usize>,
        exits: Vec<usize>,
    },
    Loop {
        start: usize,
        exit: usize,
        counter: u8,
        before: u8,
    },
}
#[derive(Default)]
struct Compiler {
    code: Vec<u8>,
    vars: BTreeMap<String, u8>,
    rules: BTreeMap<String, usize>,
    calls: Vec<(String, usize, usize, u8)>,
    blocks: Vec<Block>,
    notes: BTreeMap<(u32, u32), (String, String)>,
    module: u8,
    line: u32,
    entry: bool,
    body: bool,
    args_done: bool,
    parameters: BTreeSet<String>,
}
fn quoted(s: &str) -> Load<&str> {
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .filter(|s| !s.is_empty() && !s.contains('"') && !s.chars().any(char::is_control))
        .ok_or_else(|| Error::new("expected a nonempty double quoted literal"))
}
fn identifier(s: &str) -> Load<()> {
    if !ident(s) || s.len() > 96 || matches!(s, "true" | "false" | "and" | "or" | "not") {
        return Err(Error::new(format!("invalid identifier '{s}'")));
    }
    Ok(())
}
fn args_call(src: &str) -> Load<(&str, Vec<&str>)> {
    let (kind, body) = src
        .split_once('(')
        .ok_or_else(|| Error::new("expected '('"))?;
    let body = body
        .trim_end()
        .strip_suffix(')')
        .ok_or_else(|| Error::new("expected ')'"))?;
    Ok((kind.trim(), arguments(body)?))
}
impl Compiler {
    fn new() -> Self {
        let mut code = MAGIC.to_vec();
        code.resize(HEADER, 0);
        let mut out = Self {
            code,
            ..Self::default()
        };
        for key in ["root", "size", "available", "last", "_"] {
            out.vars.insert(key.into(), out.vars.len() as u8);
        }
        out
    }
    fn finish(mut self, modules: &[crate::Module]) -> Load<Layout> {
        if !self.entry || !self.blocks.is_empty() || !self.body {
            return Err(Error::new("incomplete or empty layout"));
        }
        for (name, patch, line, module) in std::mem::take(&mut self.calls) {
            let address = *self.rules.get(&name).ok_or_else(|| {
                let error = Error::new(format!("unknown rule '{name}'")).at(line, 1);
                if module == 0 {
                    error
                } else {
                    error.file(format!("{}.prism", modules[module as usize].id))
                }
            })?;
            self.patch(patch, address)?;
        }
        Ok(Layout {
            bytes: self.code,
            notes: self.notes,
        })
    }
    fn position(&mut self) {
        self.code.extend([LINE, self.module]);
        self.code.extend(self.line.to_le_bytes());
    }
    fn jump(&mut self, kind: u8) -> usize {
        self.code.push(kind);
        let p = self.code.len();
        self.code.extend([0; 4]);
        p
    }
    fn patch(&mut self, p: usize, destination: usize) -> Load<()> {
        let to = u32::try_from(destination).map_err(|_| Error::new("oversized program"))?;
        self.code
            .get_mut(p..p + 4)
            .ok_or_else(|| Error::new("bad branch address"))?
            .copy_from_slice(&to.to_le_bytes());
        Ok(())
    }
    fn string(&mut self, s: &str) -> Load<()> {
        let size = u16::try_from(s.len()).map_err(|_| Error::new("literal too large"))?;
        self.code.extend(size.to_le_bytes());
        self.code.extend(s.as_bytes());
        Ok(())
    }
    fn register(&self, name: &str) -> Load<u8> {
        if name == "_" {
            return Err(Error::new("cannot read the discard target"));
        }
        self.vars
            .get(name)
            .copied()
            .ok_or_else(|| Error::new(format!("unknown variable '{name}'")))
    }
    fn allocate(&mut self, name: &str) -> Load<u8> {
        if self.vars.len() >= REGISTERS {
            return Err(Error::new("layout variable limit"));
        }
        let index = self.vars.len() as u8;
        if self.vars.insert(name.into(), index).is_some() {
            return Err(Error::new(format!("variable '{name}' already declared")));
        }
        Ok(index)
    }
    fn write_name(&mut self, name: &str, declare: bool) -> Load<u8> {
        identifier(name)?;
        if name == "_" {
            return Ok(DISCARD);
        }
        if declare {
            return self.allocate(name);
        }
        let r = self.register(name)?;
        if r <= LAST || self.parameters.contains(name) {
            return Err(Error::new("cannot modify a read-only variable"));
        }
        Ok(r)
    }
    fn exprs(&mut self, args: &[&str], count: usize) -> Load<()> {
        if args.len() != count {
            return Err(Error::new(format!("expected {count} arguments")));
        }
        for a in args {
            self.expression(a)?
        }
        Ok(())
    }
    fn field(&mut self, s: &str) -> Load<()> {
        let (key, rhs) = s
            .split_once(" = ")
            .ok_or_else(|| Error::new("expected field owner.key = type(...)"))?;
        // An alias must be outside the complete field constructor. Text
        // literals can contain spaces and keywords.
        let (rhs, alias) = if rhs.trim_end().ends_with(')') {
            (rhs, None)
        } else {
            rhs.rsplit_once(" as ")
                .map_or((rhs, None), |(r, a)| (r, Some(a.trim())))
        };
        let (kind, args) = args_call(rhs)?;
        let (key_kind, default) = if let Some((owner, name)) = key.trim().split_once('.') {
            identifier(name)?;
            self.expression(owner)?;
            (KEY, name)
        } else if let Some((owner, index)) = key.trim().split_once('[') {
            self.expression(owner)?;
            let args = arguments(
                index
                    .strip_suffix(']')
                    .ok_or_else(|| Error::new("missing ']'"))?,
            )?;
            let ty = match args.len() {
                1 => INDEX,
                2 => TOKEN,
                _ => return Err(Error::new("expected index or key range")),
            };
            self.exprs(&args, args.len())?;
            (ty, "_")
        } else {
            return Err(Error::new("expected owner.name or owner[index]"));
        };
        let (ty, n) = match kind {
            "object" => (OBJECT, 2),
            "array" => (ARRAY, 2),
            "uint" => (UINT, 3),
            "int" => (SIGNED, 3),
            "number" => (CALCULATED, 3),
            "hexstr" => (HEXSTR, 3),
            "composed" => (COMPOSED, 2),
            "bits" => (BITS, 3),
            "bytes" => (BYTES, 2),
            "utf8" => (STRING, 2),
            "preview" => (PREVIEW, 2),
            "dotted" => (DOTTED, 2),
            "quoted" => (QUOTED, 2),
            "decimal" => (DECIMAL, 2),
            "bool" => (BOOL, 3),
            "null" => (NULL, 2),
            "text" => (LITERAL, 2),
            "unsigned" => (UNSIGNED, 2),
            _ => return Err(Error::new(format!("unknown field type '{kind}'"))),
        };
        if ty == LITERAL && args.len() != 3 {
            return Err(Error::new("text takes a range and a literal"));
        }
        self.exprs(if ty == LITERAL { &args[..2] } else { &args }, n)?;
        let name = alias.unwrap_or(default);
        let target = self.write_name(name, !self.vars.contains_key(name))?;
        self.code.extend([FIELD, target, key_kind, ty]);
        if key_kind == KEY {
            self.string(default)?
        }
        if ty == LITERAL {
            self.string(quoted(args[2])?)?
        }
        Ok(())
    }
    fn issue(&mut self, op: u8, rest: &str) -> Load<()> {
        let (location, tail) = rest
            .split_once('"')
            .ok_or_else(|| Error::new("expected a diagnostic message"))?;
        let (message, test) = tail
            .split_once('"')
            .ok_or_else(|| Error::new("missing end of diagnostic message"))?;
        let test = test
            .trim()
            .strip_prefix(':')
            .ok_or_else(|| Error::new("missing diagnostic condition"))?;
        let (code, args) = args_call(location)?;
        if code.len() > 96
            || !code.split('.').all(ident)
            || message.is_empty()
            || message.len() > 512
            || message.chars().any(char::is_control)
        {
            return Err(Error::new("invalid diagnostic code or message"));
        }
        self.exprs(&args, 2)?;
        self.expression(test)?;
        if op == CHECK {
            self.code[4] |= HAS_CHECK
        }
        self.code.push(op);
        self.string(code)?;
        self.string(message)?;
        self.notes.insert(
            (self.module.into(), self.line),
            (code.into(), message.into()),
        );
        Ok(())
    }
    fn probe(&mut self, rest: &str) -> Load<()> {
        let (level, tail) = rest
            .split_once(' ')
            .ok_or_else(|| Error::new("missing probe level"))?;
        let tail = tail.trim_start();
        let end = tail
            .strip_prefix('"')
            .and_then(|r| r.find('"'))
            .ok_or_else(|| Error::new("expected a quoted probe reason"))?
            + 2;
        let reason = quoted(&tail[..end])?;
        let test = tail[end..]
            .trim_start()
            .strip_prefix("if ")
            .ok_or_else(|| Error::new("expected probe condition"))?;
        let level = match level {
            "low" => 1,
            "medium" => 2,
            "high" => 3,
            _ => return Err(Error::new("unknown confidence")),
        };
        if reason.len() > 256 {
            return Err(Error::new("probe reason too long"));
        }
        self.code[4] |= HAS_PROBE;
        self.expression(test)?;
        self.code.extend([PROBE, level]);
        self.string(reason)
    }
    fn branch(&mut self, src: &str, exits: Vec<usize>) -> Load<()> {
        self.expression(src)?;
        let skip = self.jump(BRANCH);
        self.blocks.push(Block::If {
            skip: Some(skip),
            exits,
        });
        Ok(())
    }
    fn close(&mut self, rest: &str) -> Load<()> {
        let block = self
            .blocks
            .pop()
            .ok_or_else(|| Error::new("unmatched '}'"))?;
        if !rest.is_empty() {
            let Block::If {
                skip: Some(skip),
                mut exits,
            } = block
            else {
                return Err(Error::new("unexpected else"));
            };
            exits.push(self.jump(JUMP));
            self.patch(skip, self.code.len())?;
            if rest == "else {" {
                self.blocks.push(Block::If { skip: None, exits });
            } else if let Some(condition) = rest
                .strip_prefix("else if ")
                .and_then(|s| s.strip_suffix('{'))
            {
                self.position();
                self.branch(condition, exits)?;
            } else {
                return Err(Error::new("expected else or else if"));
            }
            return Ok(());
        }
        match block {
            Block::Entry if !self.args_done => return Err(Error::new("empty layout")),
            Block::Entry => self.code.push(END),
            Block::Rule => self.code.push(RETURN),
            Block::If { skip, exits } => {
                for p in exits.into_iter().chain(skip) {
                    self.patch(p, self.code.len())?
                }
            }
            Block::Loop {
                start,
                exit,
                counter,
                before,
            } => {
                self.position();
                self.code.extend([LOAD, before, LOAD, counter, PROGRESS]);
                let branch = self.jump(JUMP);
                self.patch(branch, start)?;
                self.patch(exit, self.code.len())?;
            }
        }
        Ok(())
    }
    fn statement(&mut self, s: &str) -> Load<()> {
        if let Some(rest) = s.strip_prefix('}') {
            return self.close(rest.trim());
        }
        if self.blocks.len() >= 48 {
            return Err(Error::new("layout block depth limit"));
        }
        if self.blocks.is_empty() {
            if s.starts_with("layout ") && !self.entry {
                self.blocks.push(Block::Entry);
                self.entry = true;
                return Ok(());
            }
            if !self.entry {
                return Err(Error::new("layout declaration missing"));
            }
            let name = s
                .strip_prefix("rule ")
                .and_then(|s| s.strip_suffix('{'))
                .ok_or_else(|| Error::new("expected rule declaration"))?
                .trim();
            identifier(name)?;
            if self
                .rules
                .insert(name.to_owned(), self.code.len())
                .is_some()
            {
                return Err(Error::new("duplicate rule name"));
            }
            self.blocks.push(Block::Rule);
            return Ok(());
        }
        let (command, rest) = s
            .split_once(char::is_whitespace)
            .map_or((s, ""), |(cmd, r)| (cmd, r.trim()));
        if !self.body {
            if command == "import" {
                return Ok(());
            }
            if command == "probe" {
                return self.probe(rest);
            }
            self.code.push(END);
            self.patch(5, self.code.len())?;
            self.body = true;
        }
        if command != "param" && !self.args_done {
            self.code.push(ARGS_DONE);
            self.args_done = true;
        }
        let statement_start = self.code.len();
        self.position();
        match command {
            "let" | "set" | "param" => {
                let (name, value) = rest
                    .split_once('=')
                    .ok_or_else(|| Error::new("expected assignment"))?;
                self.expression(value)?;
                let name = name.trim();
                let r = self.write_name(name, command != "set")?;
                if command == "param" {
                    if self.args_done
                        || self.blocks.len() != 1
                        || !matches!(self.blocks[0], Block::Entry)
                        || name == "_"
                    {
                        return Err(Error::new("parameters must precede the layout body"));
                    }
                    self.code.extend([PARAM, r]);
                    self.string(name)?;
                    self.parameters.insert(name.into());
                } else {
                    self.code.extend([STORE, r])
                }
            }
            "field" => self.field(rest)?,
            "if" => self.branch(
                rest.strip_suffix('{')
                    .ok_or_else(|| Error::new("missing '{'"))?,
                vec![],
            )?,
            "while" => {
                let (test, key) = rest
                    .strip_suffix('{')
                    .and_then(|s| s.rsplit_once(" by "))
                    .ok_or_else(|| Error::new("expected while test by cursor {"))?;
                // Re-enter the location instruction as well as the test,
                // including after calls into other modules.
                let start = statement_start;
                self.expression(test)?;
                let exit = self.jump(BRANCH);
                let counter = self.register(key.trim())?;
                let before = self.allocate(&format!(":loop{start}"))?;
                self.code.extend([LOAD, counter, STORE, before]);
                self.blocks.push(Block::Loop {
                    start,
                    exit,
                    counter,
                    before,
                });
            }
            "call" | "attempt" => {
                let (name, save) = rest.split_once(" save ").map_or((rest, vec![]), |(s, r)| {
                    (s, r.split(',').map(str::trim).collect())
                });
                identifier(name)?;
                if save.len() > 16 {
                    return Err(Error::new("too many saved variables"));
                }
                self.code[4] |= HAS_CALL;
                let ptr = self.jump(if command == "attempt" { ATTEMPT } else { CALL });
                self.calls
                    .push((name.into(), ptr, self.line as usize, self.module));
                // A recursive call may revisit a loop before its next progress
                // check. Save its compiler-owned checkpoint with the live values.
                let mut regs = Vec::new();
                for k in save {
                    let r = self.register(k)?;
                    if r < LAST || regs.contains(&r) {
                        return Err(Error::new("invalid or repeated saved register"));
                    }
                    regs.push(r);
                }
                for block in &self.blocks {
                    if let Block::Loop { before, .. } = block {
                        regs.push(*before)
                    }
                }
                self.code.push(regs.len() as u8);
                self.code.extend(regs);
            }
            "check" => self.issue(CHECK, rest)?,
            "assert" => self.issue(ASSERT, rest)?,
            "warn" => self.issue(WARN, rest)?,
            "info" => self.issue(INFO, rest)?,
            "enter" => {
                let message = if rest.is_empty() {
                    "nesting limit reached"
                } else {
                    quoted(rest)?
                };
                if message.len() > 512 {
                    return Err(Error::new("nesting diagnostic is too long"));
                }
                self.code.push(ENTER);
                self.string(message)?;
                self.notes.insert(
                    (self.module.into(), self.line),
                    ("limit.exceeded".into(), message.into()),
                );
            }
            "leave" if rest.is_empty() => self.code.push(LEAVE),
            _ => {
                let (op, args) = args_call(s)?;
                match op {
                    "reset_text" if args.is_empty() => self.code.push(TEXT_RESET),
                    "append_text" => {
                        self.exprs(&args, 3)?;
                        self.code.push(TEXT_APPEND);
                    }
                    "bounds" if args.len() == 3 => {
                        self.exprs(&args, 3)?;
                        self.code.push(WITHIN)
                    }
                    "bounds" => {
                        self.exprs(&args, 2)?;
                        self.code.push(BOUNDS)
                    }
                    "finish" | "segment" => {
                        self.exprs(&args, 3)?;
                        self.code
                            .push(if op == "finish" { FINISH } else { SEGMENT })
                    }
                    "link" if args.len() == 3 => {
                        self.exprs(&args[..2], 2)?;
                        let relation = quoted(args[2])?;
                        identifier(relation)?;
                        self.code.push(LINK);
                        self.string(relation)?;
                    }
                    _ => return Err(Error::new("unknown layout declaration")),
                }
            }
        }
        Ok(())
    }
    fn module(&mut self, index: u8, src: &str) -> Load<()> {
        self.module = index;
        for (i, line) in source::lines(src) {
            self.line = i as u32;
            if line.len() > 16384 || self.code.len() > 4 << 20 {
                return Err(Error::new("layout compiler limit").at(i, 1));
            }
            self.statement(line).map_err(|e| e.at(i, 1))?;
        }
        if !self.blocks.is_empty() {
            return Err(Error::new("unclosed block").at(src.lines().count() + 1, 1));
        }
        Ok(())
    }
}
pub(crate) use source::{from_text, is_layout, load};
