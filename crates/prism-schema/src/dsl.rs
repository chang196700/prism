use crate::{
    Error, Load,
    expr::{Expr, ident},
    ir::{Attr, Choice, Def, Repetition, Test, Ty, endian},
};
use prism_core::Endian;
use std::collections::BTreeSet;

/// The text DSL is line-oriented. No host functions, implicit includes or executable code.
pub fn compile(src: &str) -> Load<Def> {
    let mut def = Def::default();
    let mut names = BTreeSet::new();
    let mut done = false;
    for (line, original) in src.lines().enumerate() {
        let line = line + 1;
        let s = original
            .split_once('#')
            .map_or(original, |v| v.0)
            .trim()
            .trim_end_matches(';')
            .trim();
        if s.is_empty() {
            continue;
        }
        let error = |msg: &str| Error::new(msg).at(line, 1);
        if done {
            return Err(error("unexpected input after frame"));
        }
        if s == "}" && !def.name.is_empty() {
            done = true;
            continue;
        }
        if def.name.is_empty() {
            let mut parts = s
                .strip_suffix('{')
                .ok_or_else(|| error("expected frame Name {"))?
                .split_whitespace();
            if parts.next() != Some("frame") {
                return Err(error("expected frame declaration"));
            }
            def.name = parts
                .next()
                .filter(|id| ident(id))
                .ok_or_else(|| error("invalid frame name"))?
                .to_owned();
            def.endian = Some(Choice::Fixed(Endian::Big));
            for flag in parts {
                match flag {
                    "msb_first" => def.lsb = false,
                    "lsb_first" => def.lsb = true,
                    "le" | "be" => def.endian = Some(Choice::Fixed(endian(flag)?)),
                    _ => return Err(error(&format!("unknown frame option '{flag}'"))),
                }
            }
            continue;
        }
        let (name, rest) = s
            .split_once(char::is_whitespace)
            .ok_or_else(|| error("expected a field name and its type"))?;
        if !ident(name) || names.contains(name) {
            return Err(error("invalid or duplicate field name"));
        }
        let parse = |x: &str| -> Load<Expr> {
            let e = Expr::parse(x).map_err(|e| e.at(line, original.find(x).unwrap_or(0) + 1))?;
            for n in e.names() {
                if !matches!(n, "true" | "false" | "_" | "_io") && !names.contains(n) {
                    return Err(Error::new(format!("unknown or forward field '{n}'"))
                        .at(line, original.find(n).unwrap_or(0) + 1));
                }
            }
            Ok(e)
        };
        let mut a = Attr::new(name.into(), line);
        a.column = original.find(name).unwrap_or(0) + 1;
        let mut tail = rest.trim();
        if let Some(expr) = tail.strip_prefix('=') {
            a.value = Some(parse(expr.trim())?);
            tail = "";
        } else if tail.starts_with("bits[")
            || tail.starts_with("bytes[")
            || tail.starts_with("utf8[")
        {
            let (kind, body) = tail.split_once('[').unwrap();
            let mut nesting = 1;
            let end = body
                .char_indices()
                .find_map(|(idx, c)| {
                    match c {
                        '[' => nesting += 1,
                        ']' => nesting -= 1,
                        _ => {}
                    }
                    (nesting == 0).then_some(idx)
                })
                .ok_or_else(|| error("missing ']'"))?;
            let arg = body[..end].trim();
            if kind == "bits" {
                let bits = arg
                    .parse::<u8>()
                    .ok()
                    .filter(|n| (1..=64).contains(n))
                    .ok_or_else(|| error("expected 1 to 64 bits"))?;
                a.ty = Choice::Fixed(Ty::Bits(bits, None));
            } else {
                if arg == "*" {
                    a.eos = true
                } else {
                    a.size = Some(parse(arg)?)
                }
                if kind == "utf8" {
                    a.ty = Choice::Fixed(Ty::Text)
                }
            }
            tail = body[end + 1..].trim();
        } else {
            let (ty, t) = tail.split_once(char::is_whitespace).unwrap_or((tail, ""));
            tail = t.trim();
            let ty = match ty {
                "u8" => "u1",
                "i8" => "s1",
                "u16" => "u2",
                "u32" => "u4",
                "u64" => "u8",
                "i16" => "s2",
                "i32" => "s4",
                "i64" => "s8",
                "f32" => "f4",
                "f64" => "f8",
                "u16le" => "u2le",
                "u16be" => "u2be",
                "u32le" => "u4le",
                "u32be" => "u4be",
                "u64le" => "u8le",
                "u64be" => "u8be",
                _ => return Err(error(&format!("unknown field type '{ty}'"))),
            };
            a.ty = Choice::Fixed(Ty::parse(ty)?);
        }
        while !tail.is_empty() {
            let (op, rest) = tail
                .split_once(char::is_whitespace)
                .ok_or_else(|| error("missing modifier expression"))?;
            let end = [" expect ", " if ", " repeat ", " at ", " require "]
                .iter()
                .filter_map(|kw| rest.find(kw))
                .min()
                .unwrap_or(rest.len());
            let expr = parse(rest[..end].trim())?;
            match op {
                "if" if a.condition.is_none() => a.condition = Some(expr),
                "repeat" if a.repeat.is_none() => a.repeat = Some(Repetition::Count(expr)),
                "at" if a.pos.is_none() => a.pos = Some(expr),
                "expect" => a.checks.push(Test::Equals(expr)),
                "require" => a.checks.push(Test::Predicate(expr)),
                _ => return Err(error(&format!("unsupported or repeated modifier '{op}'"))),
            }
            tail = rest[end..].trim();
        }
        names.insert(name.to_owned());
        if def.seq.len() >= 8192 {
            return Err(error("too many fields"));
        }
        def.seq.push(a);
    }
    if !done || def.seq.is_empty() {
        return Err(Error::new("incomplete or empty frame"));
    }
    Ok(def)
}
