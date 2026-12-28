use crate::{
    Error, Load, Schema,
    expr::{Expr, Op, ident},
    loader::MAX_SOURCE,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub name: String,
    pub source: String,
    pub line: usize,
    pub binding: String,
    pub sha256: String,
}
#[derive(Debug)]
pub struct Rule {
    pub expr: Expr,
}

impl Schema {
    pub(crate) fn add_rules(&mut self, label: &str, src: &str, offset: usize) -> Load<()> {
        if self.layout.is_some() {
            return Err(Error::new("use a check in the layout or its imported rules").file(label));
        }
        if src.len() > MAX_SOURCE {
            return Err(Error::new("rule source limit").file(label));
        }
        let mut binding = None;
        let mut count = 0;
        let digest = format!("{:x}", Sha256::digest(src.as_bytes()));
        for (i, line) in src.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line_no = offset + i + 1;
            let fail = |s: String| Error::new(s).file(label).at(line_no, 1);
            if let Some(bind) = line.strip_prefix("bind ") {
                if binding.is_some() || count != 0 {
                    return Err(fail("binding must be first and unique".into()));
                }
                let (mode, expected) = bind
                    .split_once(' ')
                    .ok_or_else(|| fail("expected bind MODE SHA256".into()))?;
                let found = match mode {
                    "exact" => &self.manifest.exact,
                    "normalized" => &self.manifest.normalized,
                    "compatible" => &self.manifest.compatible,
                    _ => return Err(fail(format!("unknown binding mode {mode}"))),
                };
                if expected.trim() != found {
                    return Err(fail(format!(
                        "{mode} binding mismatch for {}, found {found}",
                        self.entry
                    )));
                }
                binding = Some(mode);
                continue;
            }
            let body = line
                .strip_prefix("require ")
                .ok_or_else(|| fail("only static require rules are supported".into()))?
                .trim();
            let (id, expr) = if let Some((k, e)) = body.split_once(':')
                && ident(k)
                && !e.starts_with(':')
            {
                (k.to_owned(), e.trim())
            } else {
                (format!("check_{:x}", Sha256::digest(body.as_bytes())), body)
            };
            if let Some(first) = self.manifest.rules.iter().find(|r| r.name == id) {
                return Err(fail(format!(
                    "rule '{id}' already defined at {}:{}",
                    first.source, first.line
                )));
            }
            if self.rules.len() >= 256 {
                return Err(fail("rule count limit".into()));
            }
            let expr = Expr::parse(expr).map_err(|e| e.file(label).at(line_no, 1))?;
            let def = &self.defs[&self.entry];
            for reference in expr.names() {
                if !matches!(reference, "true" | "false" | "_root" | "_io")
                    && !reference.contains("::")
                    && !def
                        .seq
                        .iter()
                        .chain(&def.instances)
                        .any(|a| a.name == reference)
                {
                    return Err(fail(format!("unknown field '{reference}'")));
                }
            }
            if binding==Some("compatible")&&expr.0.iter().any(|op|matches!(op,Op::Name(s)|Op::Member(s) if self.manifest.omitted.contains(s))){
                return Err(fail("this rule depends on a computed instance excluded from the compatibility projection, use normalized binding".into()))
            }
            self.manifest.rules.push(RuleInfo {
                name: id,
                source: label.into(),
                line: line_no,
                binding: binding.unwrap_or("explicit").into(),
                sha256: digest.clone(),
            });
            self.rules.push(Rule { expr });
            count += 1;
        }
        if count == 0 {
            return Err(Error::new("no require statements in rules").file(label));
        }
        Ok(())
    }
}
