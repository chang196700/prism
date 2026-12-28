//! A per-inspection arena. References are indices, never self-referential pointers.
//! All input positions are relative to a bounded Cursor.
mod eval;
mod input;
mod read;
use crate::{
    Expansion, Schema,
    ir::{self, Attr, Choice, Def, Repetition, Test, Ty},
};
use input::{Cursor, Decoded, View};
use prism_core::{Category, Context, Endian, Fault, Field, Id, Name, Parser, Result, Span, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

#[derive(Debug, Clone, Default)]
enum V {
    #[default]
    Empty,
    Bool(bool),
    Int(i128),
    Float(f64),
    Text(Rc<str>),
    Bytes(View),
    Object(usize),
    Io(usize),
    List(Rc<Vec<Slot>>),
}
#[derive(Debug, Clone, Default)]
struct Slot {
    v: V,
    field: Id,
    at: u64,
}
struct Object<'s> {
    def: &'s Def,
    parent: Option<usize>,
    root: usize,
    io: usize,
    field: Id,
    depth: u16,
    path: String,
    endian: Endian,
    index: u64,
    values: BTreeMap<&'s str, Slot>,
}
struct Vm<'s, 'c, 'i> {
    schema: &'s Schema,
    sizes: BTreeMap<&'s str, Option<u64>>,
    ctx: &'c mut Context<'i>,
    objects: Vec<Object<'s>>,
    streams: Vec<Cursor>,
    decoded: Vec<Decoded>,
    decoded_bytes: usize,
    text_bytes: usize,
    auxiliary_slots: u64,
    resolving: Vec<(usize, &'s str)>,
    deps: Option<Vec<(Id, u64)>>,
    calls: u16,
    trace: Option<&'c mut Trace>,
}
/// Optional read evidence. A branch is recorded only when its predicate or
/// selector was evaluated. Consumers should retain traces only for successful runs.
#[derive(Debug, Default)]
pub struct Trace {
    pub branches: BTreeSet<String>,
    pub last_field: String,
}
impl Parser for Schema {
    fn capabilities(&self) -> prism_core::Capabilities {
        if let Some(layout) = &self.layout {
            return layout.program().capabilities();
        }
        let checks = !self.rules.is_empty()
            || self.defs.values().any(|d| {
                d.seq
                    .iter()
                    .chain(&d.instances)
                    .any(|a| a.contents.is_some() || !a.checks.is_empty())
            });
        prism_core::Capabilities {
            validate: checks,
            ..Default::default()
        }
    }
    fn probe(&self, prefix: &[u8], size: u64) -> Option<prism_core::Evidence<'_>> {
        self.layout.as_ref()?.program().probe(prefix, size)
    }
    fn diagnostic_text(&self, fault: &Fault) -> Option<(&str, &str)> {
        self.layout.as_ref()?.text(fault)
    }
    fn id(&self) -> &str {
        self.entry()
    }
    fn parse(&self, ctx: &mut Context<'_>) -> Result<()> {
        self.execute(ctx, None)
    }
}
impl Schema {
    pub fn parse_traced(&self, ctx: &mut Context<'_>, trace: &mut Trace) -> Result<()> {
        self.execute(ctx, Some(trace))
    }
    fn execute(&self, ctx: &mut Context<'_>, trace: Option<&mut Trace>) -> Result<()> {
        if let Some(layout) = &self.layout {
            return layout.program().read(ctx, &[]);
        }
        let view = View::source(ctx.len());
        let mut vm = Vm {
            schema: self,
            sizes: BTreeMap::new(),
            ctx,
            streams: vec![Cursor::new(view)],
            objects: vec![],
            decoded: vec![],
            decoded_bytes: 0,
            text_bytes: 0,
            auxiliary_slots: 0,
            calls: 0,
            resolving: vec![],
            deps: None,
            trace,
        };
        vm.start()
    }
    /// This proof applies only to an unmodified _io.pos value compared to zero.
    /// A KSY guard can force early evaluation without ever consuming a byte.
    pub fn impossible_negative_positions(&self) -> BTreeSet<String> {
        use crate::expr::{Expr, Op};
        let mut impossible = BTreeSet::new();
        for d in self.defs.values() {
            for a in &d.seq {
                let Some(Expr(expr)) = &a.condition else {
                    continue;
                };
                let [Op::Name(n), Op::Integer(0), Op::Binary(op)] = expr.as_slice() else {
                    continue;
                };
                let Some(inst) = d.instance(n) else { continue };
                let Some(Expr(value)) = &inst.value else {
                    continue;
                };
                if op == "<"
                    && inst.condition.is_none()
                    && matches!(value.as_slice(),[Op::Name(io),Op::Member(pos)] if io=="_io"&&pos=="pos")
                {
                    impossible.insert(format!("{}.{}:iftrue", d.name, a.name));
                }
            }
        }
        impossible
    }
    /// Definition-level coverage inventory. Switch arm indices follow the source file.
    pub fn branches(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for def in self.defs.values() {
            if let Some(Choice::Switch { arms, .. }) = &def.endian {
                for i in 0..arms.len() {
                    set.insert(format!("{}._endian:case{i}", def.name));
                }
            }
            for a in def.seq.iter().chain(&def.instances) {
                let key = format!("{}.{}", def.name, a.name);
                if a.condition.is_some() {
                    for b in [true, false] {
                        set.insert(format!("{key}:if{b}"));
                    }
                } else {
                    set.insert(format!("{key}:read"));
                }
                if let Choice::Switch { arms, .. } = &a.ty {
                    for i in 0..arms.len() {
                        set.insert(format!("{key}:case{i}"));
                    }
                }
            }
        }
        set
    }
}
fn path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}.{name}")
    }
}
fn schema_error(at: u64) -> Fault {
    Fault::new(
        Category::Schema,
        "schema.reference",
        at,
        "unknown or invalid schema reference",
    )
}
impl<'s> Vm<'s, '_, '_> {
    // False branches and type parameters still occupy a slot in a frame.
    // Bound them separately because they don't emit a field and so would
    // otherwise be limited only by the much higher execution step budget.
    fn reserve_auxiliary(&mut self, at: u64, count: usize) -> Result<()> {
        let max = u64::from(self.ctx.limits().max_fields) * 4 + 256;
        if count as u64 > max.saturating_sub(self.auxiliary_slots) {
            return Err(Fault::limit(at, "schema auxiliary state limit reached"));
        }
        self.auxiliary_slots += count as u64;
        Ok(())
    }
    fn cursor(&self, obj: usize) -> Cursor {
        self.streams[self.objects[obj].io]
    }
    fn start(&mut self) -> Result<()> {
        let def = &self.schema.defs[&self.schema.entry];
        self.objects.push(Object {
            def,
            parent: None,
            root: 0,
            io: 0,
            field: 0,
            depth: 0,
            path: String::new(),
            endian: Endian::Big,
            index: 0,
            values: BTreeMap::new(),
        });
        self.sequence(0)?;
        for (index, rule) in self.schema.rules.iter().enumerate() {
            let info = &self.schema.manifest.rules[index];
            let definition = prism_core::Definition {
                index: index as u32,
                line: info.line as u32,
                column: 1,
                rule: true,
            };
            self.deps = Some(Vec::new());
            let pass = self
                .eval(0, &rule.expr, None)
                .and_then(|v| v.truth(0))
                .map_err(|e| e.located(definition))?;
            // Point at the last field actually read. A short-circuited
            // expression must not point at an unvisited operand.
            let (field, at) = self
                .deps
                .take()
                .and_then(|mut v| v.pop())
                .unwrap_or_default();
            self.ctx.check(
                field,
                pass,
                Fault::invalid("rule.require", at, "static schema rule failed").located(definition),
            )?;
        }
        // Expansion is deliberately a second pass. An ELF section can reference a later section.
        let mut i = 0;
        while i < self.objects.len() {
            let def = self.objects[i].def;
            for a in &def.instances {
                if self.objects[i].values.contains_key(a.name.as_str()) {
                    continue;
                }
                let wanted = match &self.schema.expansion {
                    Expansion::Lazy => false,
                    Expansion::All => true,
                    Expansion::Paths(paths) => {
                        let prefix = path(&self.objects[i].path, &a.name);
                        paths.iter().any(|p| {
                            p.strip_prefix("$.")
                                .unwrap_or(p)
                                .strip_prefix(&prefix)
                                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
                        })
                    }
                };
                if wanted {
                    self.property(i, &a.name)?;
                }
            }
            i += 1;
        }
        for obj in &self.objects {
            for a in &obj.def.instances {
                if !obj.values.contains_key(a.name.as_str()) {
                    self.ctx
                        .field(obj.field, a.name.as_str(), Span::bytes(0, 0), Value::Lazy)?;
                }
            }
        }
        Ok(())
    }
    fn choose<'t, T>(
        &mut self,
        obj: usize,
        name: &str,
        choice: &'t Choice<T>,
    ) -> Result<Option<&'t T>> {
        match choice {
            Choice::Fixed(v) => Ok(Some(v)),
            Choice::Switch {
                selector,
                arms,
                otherwise,
            } => {
                let value = self.eval(obj, selector, None)?;
                for (i, (case, ty)) in arms.iter().enumerate() {
                    let candidate = self.eval(obj, case, None)?;
                    if value.compare(&candidate, self.cursor(obj).at())?
                        == Some(std::cmp::Ordering::Equal)
                    {
                        if let Some(trace) = self.trace.as_deref_mut() {
                            trace
                                .branches
                                .insert(format!("{}.{name}:case{i}", self.objects[obj].def.name));
                        }
                        return Ok(Some(ty));
                    }
                }
                Ok(otherwise.as_ref())
            }
        }
    }
    fn sequence(&mut self, obj: usize) -> Result<()> {
        let def = self.objects[obj].def;
        let at = self.cursor(obj).at();
        if self.objects[obj].depth > self.ctx.limits().max_depth || self.calls >= 48 {
            return Err(Fault::limit(at, "schema nesting limit reached"));
        }
        self.calls += 1;
        if let Some(spec) = &def.endian {
            self.objects[obj].endian = *self
                .choose(obj, "_endian", spec)?
                .ok_or_else(|| Fault::invalid("schema.endian", at, "no matching byte order"))?;
        }
        for a in &def.seq {
            let slot = self.read_attr(obj, a)?;
            self.objects[obj].values.insert(&a.name, slot);
        }
        self.calls -= 1;
        Ok(())
    }
    fn property(&mut self, obj: usize, key: &str) -> Result<Slot> {
        if let Some(value) = self.objects[obj].values.get(key) {
            return Ok(value.clone());
        }
        let def = self.objects[obj].def;
        let at = self.cursor(obj).at();
        let attr = def.instance(key).ok_or_else(|| schema_error(at))?;
        if self.resolving.contains(&(obj, key)) {
            return Err(Fault::new(
                Category::Schema,
                "schema.cycle",
                at,
                "cyclic instance dependency",
            ));
        }
        if self.calls >= 48 || self.resolving.len() >= self.ctx.limits().max_depth as usize {
            return Err(Fault::limit(at, "schema instance depth exceeded"));
        }
        self.calls += 1;
        self.resolving.push((obj, &attr.name));
        let value = self.read_attr(obj, attr)?;
        self.resolving.pop();
        self.calls -= 1;
        self.objects[obj].values.insert(&attr.name, value.clone());
        Ok(value)
    }
    fn definition(&self, obj: usize, a: &Attr) -> prism_core::Definition {
        let key = self.objects[obj]
            .def
            .name
            .split("::")
            .next()
            .unwrap_or_default();
        let index = self
            .schema
            .manifest
            .modules
            .binary_search_by(|m| m.id.as_str().cmp(key))
            .unwrap_or(0);
        prism_core::Definition {
            index: index as u32,
            rule: false,
            line: a.line as u32,
            column: a.column as u32,
        }
    }
    fn read_attr(&mut self, obj: usize, a: &'s Attr) -> Result<Slot> {
        self.read_inner(obj, a)
            .map_err(|e| e.located(self.definition(obj, a)))
    }
    fn read_inner(&mut self, obj: usize, a: &'s Attr) -> Result<Slot> {
        let at = self.cursor(obj).at();
        self.ctx.step(at)?;
        if let Some(trace) = self.trace.as_deref_mut() {
            trace.last_field = format!("{}.{}", self.objects[obj].def.name, a.name);
        }
        let enabled = if let Some(cond) = &a.condition {
            self.eval(obj, cond, None)?.truth(at)?
        } else {
            true
        };
        if let Some(trace) = self.trace.as_deref_mut() {
            let suffix = if a.condition.is_none() {
                "read"
            } else if enabled {
                "iftrue"
            } else {
                "iffalse"
            };
            trace.branches.insert(format!(
                "{}.{}:{suffix}",
                self.objects[obj].def.name, a.name
            ));
        }
        if !enabled {
            self.reserve_auxiliary(at, 1)?;
            return Ok(Slot::default());
        }
        let owner = self.objects[obj].field;
        if let Some(expr) = &a.value {
            let saved = self.deps.replace(vec![]);
            let v = self.eval(obj, expr, None)?;
            let mut deps = self.deps.take().unwrap_or_default();
            self.deps = saved;
            // A computed byte value can select an existing view, including
            // a decoded one. Keep its byte provenance as well as graph edges.
            let view = match &v {
                V::Bytes(view) => Some(*view),
                _ => None,
            };
            let id = self.emit(
                obj,
                a,
                owner,
                a.name.as_str().into(),
                view.map_or(Span::bytes(0, 0), |s| s.raw),
                &v,
                None,
            )?;
            if let Some(raw) = view {
                self.map(id, raw, raw.logical())?;
            }
            deps.sort_unstable();
            deps.dedup();
            let at = view
                .map(|v| v.raw.offset)
                .or_else(|| deps.first().map(|(_, at)| *at))
                .unwrap_or(0);
            for (to, _) in deps {
                self.ctx.link(id, to, "depends_on")?
            }
            return Ok(Slot { v, field: id, at });
        }
        let io = if let Some(expr) = &a.io {
            let V::Io(i) = self.eval(obj, expr, None)? else {
                return Err(schema_error(at));
            };
            i
        } else {
            self.objects[obj].io
        };
        let save = self.streams[io];
        if let Some(expr) = &a.pos {
            let offset = self.eval(obj, expr, None)?.count(at)?;
            self.streams[io].seek(offset)?
        }
        let slot = if let Some(rep) = &a.repeat {
            self.repeat(obj, a, io, rep)?
        } else {
            self.one(obj, a, io, owner, Name::Key(&a.name), None)?
        };
        if a.pos.is_some() {
            self.streams[io] = save;
        }
        Ok(slot)
    }
    fn repeat(&mut self, obj: usize, a: &'s Attr, io: usize, rep: &Repetition) -> Result<Slot> {
        let start = self.streams[io];
        let count = if let Repetition::Count(e) = rep {
            Some(self.eval(obj, e, None)?.count(start.at())?)
        } else {
            None
        };
        let id = self.ctx.field(
            self.objects[obj].field,
            a.name.as_str(),
            Span::bytes(start.at(), 0),
            Value::Array,
        )?;
        let mut list = Vec::new();
        let saved = self.objects[obj].index;
        loop {
            let i = list.len() as u64;
            let cursor = self.streams[io];
            if count == Some(i) || (matches!(rep, Repetition::Eos) && cursor.eof()) {
                break;
            }
            if list.len() >= self.ctx.limits().max_fields as usize {
                return Err(Fault::limit(cursor.at(), "array entry limit exceeded"));
            }
            self.objects[obj].index = i;
            self.ctx.step(cursor.at())?;
            let slot = self.one(obj, a, io, id, Name::Index(i), Some(i))?;
            let stop = if let Repetition::Until(test) = rep {
                self.eval(obj, test, Some(&slot.v))?.truth(cursor.at())?
            } else {
                false
            };
            list.push(slot);
            if stop {
                break;
            }
            let end = self.streams[io];
            if count.is_none() && cursor.pos == end.pos && cursor.bit == end.bit {
                return Err(Fault::new(
                    Category::Schema,
                    "schema.progress",
                    cursor.at(),
                    "repetition did not advance input",
                ));
            }
        }
        self.objects[obj].index = saved;
        let range = start.consumed(self.streams[io])?;
        self.ctx.finish(id, range.raw)?;
        self.map(id, range, range.logical())?;
        Ok(Slot {
            v: V::List(Rc::new(list)),
            field: id,
            at: range.raw.offset,
        })
    }
}
