use super::{Category, Fault, Result, Slot, V, Vm, ir};
use crate::expr::{Expr, Op};
use std::{cmp::Ordering, rc::Rc};

fn mismatch(at: u64) -> Fault {
    Fault::new(
        Category::Schema,
        "schema.type",
        at,
        "expression type mismatch",
    )
}
fn math(at: u64) -> Fault {
    Fault::invalid(
        "schema.arithmetic",
        at,
        "invalid arithmetic, division by zero or overflow",
    )
}
fn bounds(at: u64) -> Fault {
    Fault::invalid("schema.index", at, "array index out of range")
}

impl V {
    pub(super) fn int(&self, at: u64) -> Result<i128> {
        match self {
            V::Int(i) => Ok(*i),
            V::Bool(b) => Ok(i128::from(*b)),
            _ => Err(mismatch(at)),
        }
    }
    pub(super) fn count(&self, at: u64) -> Result<u64> {
        u64::try_from(self.int(at)?).map_err(|_| {
            Fault::invalid(
                "schema.size",
                at,
                "negative or oversized length or position",
            )
        })
    }
    pub(super) fn truth(&self, at: u64) -> Result<bool> {
        match self {
            V::Bool(b) => Ok(*b),
            V::Int(i) => Ok(*i != 0),
            V::Empty => Ok(false),
            _ => Err(mismatch(at)),
        }
    }
    fn number(&self, at: u64) -> Result<f64> {
        match self {
            V::Float(n) => Ok(*n),
            _ => Ok(self.int(at)? as f64),
        }
    }
    pub(super) fn compare(&self, b: &Self, at: u64) -> Result<Option<Ordering>> {
        Ok(match (self, b) {
            (V::Empty, V::Empty) => Some(Ordering::Equal),
            (V::Empty, _) | (_, V::Empty) => None,
            (V::Text(a), V::Text(b)) => Some(a.cmp(b)),
            (V::Float(_), _) | (_, V::Float(_)) => self.number(at)?.partial_cmp(&b.number(at)?),
            (V::Object(a), V::Object(b)) => Some(a.cmp(b)),
            _ => Some(self.int(at)?.cmp(&b.int(at)?)),
        })
    }
    fn binary(self, op: &str, b: Self, at: u64) -> Result<Self> {
        use Ordering::*;
        if matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
            let eq = self.compare(&b, at)?;
            return Ok(V::Bool(match op {
                "==" => eq == Some(Equal),
                "!=" => eq != Some(Equal),
                "<" => eq == Some(Less),
                "<=" => matches!(eq, Some(Less | Equal)),
                ">" => eq == Some(Greater),
                _ => matches!(eq, Some(Greater | Equal)),
            }));
        }
        if matches!(self, V::Float(_)) || matches!(b, V::Float(_)) {
            let x = self.number(at)?;
            let y = b.number(at)?;
            return Ok(V::Float(match op {
                "+" => x + y,
                "-" => x - y,
                "*" => x * y,
                "/" => x / y,
                _ => return Err(mismatch(at)),
            }));
        }
        let x = self.int(at)?;
        let y = b.int(at)?;
        let n = match op {
            "+" => x.checked_add(y),
            "-" => x.checked_sub(y),
            "*" => x.checked_mul(y),
            "/" => x.checked_div(y),
            "%" => x.checked_rem_euclid(y),
            "&" => Some(x & y),
            "|" => Some(x | y),
            "^" => Some(x ^ y),
            "<<" => u32::try_from(y)
                .ok()
                .and_then(|shift| x.checked_shl(shift).filter(|z| (*z >> shift) == x)),
            ">>" => u32::try_from(y).ok().and_then(|shift| x.checked_shr(shift)),
            _ => return Err(mismatch(at)),
        };
        Ok(V::Int(n.ok_or_else(|| math(at))?))
    }
}
impl<'s> Vm<'s, '_, '_> {
    fn used(&mut self, slot: Slot) -> V {
        if slot.field != 0
            && let Some(deps) = &mut self.deps
        {
            deps.push((slot.field, slot.at))
        }
        slot.v
    }
    fn variable(&mut self, obj: usize, name: &str, current: Option<&V>) -> Result<V> {
        let o = &self.objects[obj];
        let io = o.io;
        let at = self.streams[io].at();
        match name {
            "true" => Ok(V::Bool(true)),
            "false" => Ok(V::Bool(false)),
            "_" => current.cloned().ok_or_else(|| mismatch(at)),
            "_root" => Ok(V::Object(o.root)),
            "_parent" => Ok(o.parent.map_or(V::Empty, V::Object)),
            "_io" => Ok(V::Io(io)),
            "_index" => Ok(V::Int(o.index as i128)),
            "_sizeof" => o
                .def
                .fixed_size(&self.schema.defs, &mut self.sizes, 0)
                .map(|n| V::Int(n as i128))
                .ok_or_else(|| mismatch(at)),
            _ if name.contains("::") => {
                let (kind, symbol) = name.rsplit_once("::").unwrap();
                let n = ir::enumeration(&self.schema.defs, &o.def.name, kind)
                    .and_then(|e| e.names.get(symbol))
                    .ok_or_else(|| {
                        Fault::new(Category::Schema, "schema.enum", at, "unknown enum constant")
                    })?;
                Ok(V::Int(*n))
            }
            _ => {
                let slot = self.property(obj, name)?;
                Ok(self.used(slot))
            }
        }
    }
    fn member(&mut self, base: V, k: &str, at: u64) -> Result<V> {
        match (base, k) {
            (V::Object(i), k) => self.variable(i, k, None),
            (V::Io(i), "pos") => Ok(V::Int(self.streams[i].pos as i128)),
            (V::Io(i), "size") => Ok(V::Int(self.streams[i].view.len as i128)),
            (V::Io(i), "eof") => Ok(V::Bool(self.streams[i].eof())),
            (V::Bytes(v), "length" | "size" | "len" | "byte_len") => Ok(V::Int(v.len as i128)),
            (V::Text(s), "byte_len") => Ok(V::Int(s.len() as i128)),
            (V::Text(s), "length" | "len") => Ok(V::Int(s.chars().count() as i128)),
            (V::List(a), "size" | "length" | "len") => Ok(V::Int(a.len() as i128)),
            (V::List(a), "first") => Ok(self.used(a.first().ok_or_else(|| bounds(at))?.clone())),
            (V::List(a), "last") => Ok(self.used(a.last().ok_or_else(|| bounds(at))?.clone())),
            (v, "to_i") => Ok(V::Int(v.int(at)?)),
            (V::Empty, _) => Ok(V::Empty),
            _ => Err(mismatch(at)),
        }
    }
    fn method(&mut self, base: V, name: &str, args: &[V], at: u64) -> Result<V> {
        match (base, name, args) {
            (V::Bytes(v), "to_s", [V::Text(enc)]) => Ok(V::Text(self.text(v, enc)?.into())),
            (V::Text(s), "substring", [a, b]) => {
                let start = usize::try_from(a.count(at)?).map_err(|_| bounds(at))?;
                let stop = usize::try_from(b.count(at)?).map_err(|_| bounds(at))?;
                if stop < start || stop > s.chars().count() {
                    return Err(bounds(at));
                }
                let sub = s.chars().skip(start).take(stop - start).collect::<String>();
                self.text_credit(at, sub.len() as u64)?;
                Ok(V::Text(Rc::from(sub)))
            }
            _ => Err(mismatch(at)),
        }
    }
    pub(super) fn eval(&mut self, obj: usize, expr: &Expr, current: Option<&V>) -> Result<V> {
        let at = self.streams[self.objects[obj].io].at();
        let mut stack = Vec::with_capacity(4);
        let mut pc = 0;
        let pop = |s: &mut Vec<V>| s.pop().ok_or_else(|| mismatch(at));
        while let Some(op) = expr.0.get(pc) {
            self.ctx.step(at)?;
            pc += 1;
            let v = match op {
                Op::Integer(n) => V::Int(*n),
                Op::Float(n) => V::Float(*n),
                Op::Str(s) => {
                    self.text_credit(at, s.len() as u64)?;
                    V::Text(Rc::from(s.as_str()))
                }
                Op::Name(name) => self.variable(obj, name, current)?,
                Op::Call(..) => return Err(mismatch(at)),
                Op::Member(key) => self.member(pop(&mut stack)?, key, at)?,
                Op::Method(k, n) => {
                    let args =
                        stack.split_off(stack.len().checked_sub(*n).ok_or_else(|| mismatch(at))?);
                    self.method(pop(&mut stack)?, k, &args, at)?
                }
                Op::Cast(t) => {
                    let value = pop(&mut stack)?;
                    match (t.as_str(), value) {
                        ("f8", v) => V::Float(v.number(at)?),
                        ("u4", v) => V::Int((v.int(at)? as u32).into()),
                        (kind, V::Object(id))
                            if self.objects[id].def.name.rsplit("::").next() == Some(kind) =>
                        {
                            V::Object(id)
                        }
                        _ => return Err(mismatch(at)),
                    }
                }
                Op::Index => {
                    let index = pop(&mut stack)?.count(at)?;
                    match pop(&mut stack)? {
                        V::List(a) => {
                            let i = usize::try_from(index).map_err(|_| bounds(at))?;
                            self.used(a.get(i).ok_or_else(|| bounds(at))?.clone())
                        }
                        V::Bytes(v) => {
                            if index >= v.len {
                                return Err(bounds(at));
                            }
                            let mut b = [0];
                            self.read(v, index, &mut b)?;
                            V::Int(b[0] as i128)
                        }
                        _ => return Err(mismatch(at)),
                    }
                }
                Op::Unary(op) => {
                    let v = pop(&mut stack)?;
                    match op.as_str() {
                        "-" => match v {
                            V::Float(n) => V::Float(-n),
                            _ => V::Int(v.int(at)?.checked_neg().ok_or_else(|| math(at))?),
                        },
                        "+" => v,
                        "~" => V::Int(!v.int(at)?),
                        _ => V::Bool(!v.truth(at)?),
                    }
                }
                Op::Binary(op) => {
                    let b = pop(&mut stack)?;
                    pop(&mut stack)?.binary(op, b, at)?
                }
                Op::Guard(expect, jump) => {
                    let test = pop(&mut stack)?.truth(at)?;
                    if *expect == test {
                        stack.push(V::Bool(test));
                        pc = *jump
                    }
                    continue;
                }
                Op::Branch(jump) => {
                    if !pop(&mut stack)?.truth(at)? {
                        pc = *jump
                    }
                    continue;
                }
                Op::Jump(jump) => {
                    pc = *jump;
                    continue;
                }
            };
            stack.push(v)
        }
        if stack.len() != 1 {
            return Err(mismatch(at));
        }
        pop(&mut stack)
    }
}
