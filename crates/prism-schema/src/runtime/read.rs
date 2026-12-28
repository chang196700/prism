use super::*;

impl<'s> Vm<'s, '_, '_> {
    fn label(&self, obj: usize, a: &Attr, v: &V) -> Option<&'s str> {
        let k = a.enumeration.as_ref()?;
        let defs = &self.schema.defs;
        let e = ir::enumeration(defs, &self.objects[obj].def.name, k)?;
        e.values.get(&v.int(0).ok()?).map(String::as_str)
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit(
        &mut self,
        obj: usize,
        a: &'s Attr,
        parent: Id,
        name: Name<'_>,
        span: Span,
        v: &V,
        endian: Option<Endian>,
    ) -> Result<Id> {
        let label = self.label(obj, a, v);
        let value = match v {
            V::Int(i)
                if *i < 0 || matches!(a.ty, Choice::Fixed(Ty::Number { signed: true, .. })) =>
            {
                Value::Int(i64::try_from(*i).map_err(|_| Fault::overflow(span.offset))?)
            }
            V::Int(i) => Value::UInt(u64::try_from(*i).map_err(|_| Fault::overflow(span.offset))?),
            V::Bool(b) => Value::Bool(*b),
            V::Float(n) => Value::Float(*n),
            V::Text(s) => Value::Text(s.as_ref()),
            V::Object(i) => Value::Reference(self.objects[*i].field),
            V::List(_) => Value::Array,
            V::Bytes(view) if a.terminator.is_some() => Value::BytePrefix(view.len),
            V::Bytes(_) => Value::Bytes,
            V::Empty => Value::Null,
            V::Io(_) => return Err(schema_error(span.offset)),
        };
        let id = self.ctx.emit(Field {
            id: 0,
            parent,
            name,
            value,
            span,
            endian,
            label,
            computed: a.value.is_some(),
        })?;
        if let Value::Reference(other) = value
            && other != 0
        {
            self.ctx.link(id, other, "refers_to")?
        }
        // A validity expression may refer to the current field by name (iTXt).
        if !a.checks.is_empty() && a.repeat.is_none() {
            self.objects[obj].values.insert(
                &a.name,
                Slot {
                    field: id,
                    v: v.clone(),
                    at: span.offset,
                },
            );
        }
        for t in &a.checks {
            let validation = match t {
                Test::Known => label.is_some(),
                Test::Equals(e) => v
                    .compare(&self.eval(obj, e, Some(v))?, span.offset)?
                    .is_some_and(|o| o.is_eq()),
                Test::Min(e) => v
                    .compare(&self.eval(obj, e, Some(v))?, span.offset)?
                    .is_some_and(|o| o.is_ge()),
                Test::Max(e) => v
                    .compare(&self.eval(obj, e, Some(v))?, span.offset)?
                    .is_some_and(|o| o.is_le()),
                Test::Predicate(e) => self.eval(obj, e, Some(v))?.truth(span.offset)?,
                Test::OneOf(values) => {
                    let mut ok = false;
                    for choice in values {
                        if v.compare(&self.eval(obj, choice, Some(v))?, span.offset)?
                            .is_some_and(|o| o.is_eq())
                        {
                            ok = true;
                            break;
                        }
                    }
                    ok
                }
            };
            self.ctx.check(
                id,
                validation,
                Fault::invalid("schema.valid", span.offset, "schema validation failed")
                    .located(self.definition(obj, a)),
            )?;
        }
        Ok(id)
    }
    pub(super) fn one(
        &mut self,
        obj: usize,
        a: &'s Attr,
        io: usize,
        parent: Id,
        name: Name<'_>,
        index: Option<u64>,
    ) -> Result<Slot> {
        let chosen = self.choose(obj, &a.name, &a.ty)?;
        if chosen.is_none() && !a.eos && a.size.is_none() {
            self.reserve_auxiliary(self.streams[io].at(), 1)?;
            return Ok(Slot::default());
        }
        let ty = chosen.unwrap_or(&Ty::Bytes);
        let def = self.objects[obj].def;
        let at = self.streams[io].at();
        if let Ty::Bits(width, lsb) = ty {
            let (n, span, logical) = self.bits(io, *width, lsb.unwrap_or(def.lsb))?;
            let v = if *width == 1 {
                V::Bool(n != 0)
            } else {
                V::Int(n as i128)
            };
            let field = self.emit(obj, a, parent, name, span, &v, None)?;
            self.map(field, self.streams[io].view, logical)?;
            return Ok(Slot {
                v,
                field,
                at: span.offset,
            });
        }
        self.streams[io].align();
        let start = self.streams[io];
        let extent = if let Some(size) = &a.size {
            Some(self.eval(obj, size, None)?.count(at)?)
        } else if a.eos {
            Some(start.view.len - start.pos)
        } else {
            None
        };
        let window = if let Some(n) = extent {
            let input = self.streams[io].take(n)?;
            if let Some(expected) = &a.contents {
                if n != expected.len() as u64 {
                    return Err(Fault::invalid(
                        "schema.contents",
                        at,
                        "unexpected signature length",
                    ));
                }
                let mut data = vec![0; expected.len()];
                self.read(input, 0, &mut data)?;
                if data != *expected {
                    return Err(Fault::invalid("schema.contents", at, "signature mismatch"));
                }
                self.ctx.check(
                    parent,
                    true,
                    Fault::invalid("schema.contents", at, "signature mismatch"),
                )?;
            }
            Some(if a.zlib { self.inflate(input)? } else { input })
        } else {
            None
        };
        if a.zlib && window.is_none() {
            return Err(schema_error(at));
        }
        let mut byte_order = None;
        let (value, storage) = match ty {
            Ty::Number {
                n,
                signed,
                float,
                endian,
            } => {
                let order = endian.unwrap_or(self.objects[obj].endian);
                if *n > 1 {
                    byte_order = Some(order)
                }
                let v = if let Some(view) = window {
                    view.sub(0, *n as u64)?
                } else {
                    self.streams[io].take(*n as u64)?
                };
                let mut bytes = [0u8; 8];
                self.read(v, 0, &mut bytes[..*n as usize])?;
                let raw = order.decode(&bytes[..*n as usize]);
                let value = if *float {
                    V::Float(if *n == 4 {
                        f32::from_bits(raw as u32) as f64
                    } else {
                        f64::from_bits(raw)
                    })
                } else if *signed {
                    let shift = 64 - u32::from(*n) * 8;
                    V::Int(((raw << shift) as i64 >> shift) as i128)
                } else {
                    V::Int(raw as i128)
                };
                (value, v)
            }
            Ty::Bytes | Ty::Text | Ty::Strz => {
                let term = a.terminator.or_else(|| matches!(ty, Ty::Strz).then_some(0));
                let available = match window {
                    Some(v) => v,
                    None => start.view.sub(start.pos, start.view.len - start.pos)?,
                };
                let (content, consumed) = if let Some(t) = term {
                    self.terminated(available, t, window.is_none() && a.eos_error)?
                } else {
                    (available, available.len)
                };
                let storage = if window.is_none() {
                    self.streams[io].take(consumed)?
                } else {
                    available
                };
                let value = if matches!(ty, Ty::Bytes) {
                    V::Bytes(content)
                } else {
                    V::Text(self.text(content, &a.encoding)?.into())
                };
                (value, storage)
            }
            Ty::User(kind, args) => {
                let nested = ir::resolve(&self.schema.defs, &def.name, kind)
                    .ok_or_else(|| schema_error(at))?;
                self.reserve_auxiliary(at, nested.params.len())?;
                let mut values = BTreeMap::new();
                for (param, arg) in nested.params.iter().zip(args) {
                    let v = self.eval(obj, arg, None)?;
                    values.insert(param.as_str(), Slot { v, field: 0, at });
                }
                let parent_obj = if let Some(expr) = &a.parent {
                    let V::Object(owner) = self.eval(obj, expr, None)? else {
                        return Err(schema_error(at));
                    };
                    owner
                } else {
                    obj
                };
                let inner = if let Some(v) = window {
                    self.streams.push(Cursor::new(v));
                    self.streams.len() - 1
                } else {
                    io
                };
                let span = window.map_or(Span::bytes(at, 0), |v| v.raw);
                let field = self.ctx.field(parent, name, span, Value::Object)?;
                if let Some(v) = window {
                    self.map(field, v, v.logical())?
                }
                let id = self.objects.len();
                let root = if nested.name.contains("::") {
                    self.objects[obj].root
                } else {
                    id
                };
                let mut path = path(&self.objects[obj].path, &a.name);
                if let Some(i) = index {
                    path.push_str(&format!("[{i}]"))
                }
                self.text_credit(at, path.len() as u64)?;
                let depth = self.objects[obj].depth + 1;
                let inherited = self.objects[obj].endian;
                self.objects.push(Object {
                    def: nested,
                    parent: Some(parent_obj),
                    root,
                    io: inner,
                    field,
                    depth,
                    path,
                    endian: inherited,
                    index: 0,
                    values,
                });
                self.sequence(id)?;
                if window.is_none() {
                    let range = start.consumed(self.streams[io])?;
                    self.ctx.finish(field, range.raw)?;
                    self.map(field, range, range.logical())?;
                }
                return Ok(Slot {
                    v: V::Object(id),
                    field,
                    at: span.offset,
                });
            }
            Ty::Bits(..) => unreachable!(),
        };
        let field = self.emit(obj, a, parent, name, storage.raw, &value, byte_order)?;
        self.map(field, storage, storage.logical())?;
        Ok(Slot {
            v: value,
            field,
            at: storage.raw.offset,
        })
    }
}
