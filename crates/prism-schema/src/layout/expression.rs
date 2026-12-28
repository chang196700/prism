//! Reuse the Prism/KSY expression grammar. Only checked unsigned operands,
//! byte literals, registered variables and a finite set of pure operations
//! are available in a portable layout.
use super::{Compiler, Error, Load};
use crate::expr::{Expr, Op};
use prism_layout::op::*;

impl Compiler {
    pub(super) fn expression(&mut self, src: &str) -> Load<()> {
        let expr = Expr::layout(src)?;
        let mut points = Vec::with_capacity(expr.0.len() + 1);
        let mut jumps = vec![];
        for ins in expr.0 {
            points.push(self.code.len());
            let op = match ins {
                Op::Integer(n) => {
                    self.constant(
                        u64::try_from(n)
                            .map_err(|_| Error::new("expected unsigned 64-bit operand"))?,
                    );
                    continue;
                }
                Op::Str(s) => {
                    if s.is_empty() || s.len() > 8 {
                        return Err(Error::new("expected 1 to 8 bytes in literal"));
                    }
                    self.constant(prism_core::Endian::Big.decode(s.as_bytes()));
                    continue;
                }
                Op::Name(k) => match k.as_str() {
                    "true" | "false" => {
                        self.constant(u64::from(k == "true"));
                        continue;
                    }
                    _ => {
                        let r = self.register(&k)?;
                        self.code.extend([LOAD, r]);
                        continue;
                    }
                },
                Op::Unary(k) => match k.as_str() {
                    "+" => continue,
                    "!" | "not" => NOT,
                    "~" => INVERT,
                    _ => return Err(Error::new("unsupported unsigned unary operator")),
                },
                Op::Binary(k) => match k.as_str() {
                    "+" => ADD,
                    "-" => SUB,
                    "*" => MUL,
                    "/" => DIV,
                    "%" => MOD,
                    "&" => BITAND,
                    "|" => BITOR,
                    "^" => XOR,
                    "<<" => SHL,
                    ">>" => SHR,
                    "==" => EQ,
                    "!=" => NE,
                    ">" => GT,
                    ">=" => GE,
                    "<" => LT,
                    "<=" => LE,
                    _ => return Err(Error::new("unsupported layout binary operator")),
                },
                Op::Call(k, n) => match (k.as_str(), n) {
                    ("min", 2) => MIN,
                    ("max", 2) => MAX,
                    ("between", 3) => BETWEEN,
                    ("oneof", 2..=32) => {
                        self.code.extend([ONE_OF, n as u8 - 1]);
                        continue;
                    }
                    ("byte", 1) => BYTE,
                    ("peek", 1) => PEEK,
                    ("read", 3) => NUMBER,
                    ("be", 2) => BE,
                    ("scan", 3) => SCAN,
                    ("skip", 2) => SKIP,
                    ("skip_range", 3 | 4) => {
                        self.code.extend([SKIP_RANGE, n as u8]);
                        continue;
                    }
                    ("radix", 3) => RADIX,
                    ("utf8_width", 1) => UTF8_WIDTH,
                    ("sum16", 3) => SUM16,
                    ("sum8", 2) => SUM8,
                    ("same", 3) => SAME,
                    ("crc", 5) => CRC,
                    ("fold", 1) => FOLD,
                    ("alpha", 1) => ALPHA,
                    _ => {
                        return Err(Error::new(format!(
                            "unknown layout operation or arity '{k}/{n}'"
                        )));
                    }
                },
                Op::Guard(yes, dest) => {
                    jumps.push((self.jump(if yes { OR } else { AND }), dest));
                    continue;
                }
                Op::Jump(dest) => {
                    jumps.push((self.jump(JUMP), dest));
                    continue;
                }
                Op::Branch(dest) => {
                    jumps.push((self.jump(BRANCH), dest));
                    continue;
                }
                _ => return Err(Error::new("unsupported expression in a portable layout")),
            };
            self.code.push(op);
        }
        points.push(self.code.len());
        for (patch, index) in jumps {
            self.patch(
                patch,
                *points
                    .get(index)
                    .ok_or_else(|| Error::new("invalid expression branch"))?,
            )?;
        }
        Ok(())
    }
    fn constant(&mut self, n: u64) {
        if let Ok(small) = u8::try_from(n) {
            self.code.extend([SMALL, small])
        } else {
            self.code.push(CONST);
            self.code.extend(n.to_le_bytes());
        }
    }
}

// Split an argument list while preserving nested conditional expressions,
// quotes and function calls. The expression compiler handles token limits.
pub(super) fn arguments(src: &str) -> Load<Vec<&str>> {
    if src.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut depth = 0u32;
    let mut quoted = None;
    let mut escape = false;
    let mut start = 0;
    let mut out = Vec::new();
    for (i, b) in src.bytes().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if let Some(q) = quoted {
            if b == q {
                quoted = None
            } else if b == b'\\' {
                escape = true
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quoted = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::new("unmatched ')'"))?
            }
            b',' if depth == 0 => {
                if out.len() >= 32 {
                    return Err(Error::new("too many arguments"));
                }
                out.push(src[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 || quoted.is_some() {
        return Err(Error::new("unclosed argument list"));
    }
    out.push(src[start..].trim());
    Ok(out)
}
