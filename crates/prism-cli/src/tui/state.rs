use super::{FileSession, Lang, picker::Picker};
use crate::{
    args::address,
    display::{printable, state},
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use prism::{Encoding, Id, Inspection, Node, Parser, Projection, formats};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{self, Write},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Fields,
    Hex,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    Search,
    Goto,
    Export,
    Schema,
}
pub enum Action {
    ExpandAll,
    Stay,
    Quit,
    Expand(String),
    Format(String),
    Schema(String),
}
#[derive(Default)]
pub struct Tree {
    pub children: Vec<Vec<Id>>,
    pub visible: Vec<(Id, u16)>,
    pub folded: BTreeSet<Id>,
    positions: Vec<usize>,
}
impl Tree {
    fn new(data: &Inspection) -> Self {
        let mut children = vec![Vec::new(); data.fields().len() + 1];
        for f in data.fields() {
            children[f.parent as usize].push(f.id)
        }
        let mut t = Self {
            children,
            ..Default::default()
        };
        t.refresh();
        t
    }
    pub fn refresh(&mut self) {
        self.visible.clear();
        self.positions.clear();
        self.positions.resize(self.children.len(), usize::MAX);
        let mut pending = vec![(0, 0u16)];
        while let Some((parent, depth)) = pending.pop() {
            if parent != 0 {
                self.positions[parent as usize] = self.visible.len();
                self.visible.push((parent, depth - 1))
            }
            if !self.folded.contains(&parent) {
                for child in self.children[parent as usize].iter().rev() {
                    pending.push((*child, depth.saturating_add(1)))
                }
            }
        }
    }
}
pub struct Browser {
    pub lang: Lang,
    pub title: String,
    pub tree: Tree,
    pub row: usize,
    pub cursor: u64,
    pub focus: Focus,
    pub cols: u64,
    pub page: usize,
    pub top: usize,
    pub prompt: Option<Prompt>,
    pub picker: Option<Picker>,
    pub buffer: String,
    pub message: String,
    pub help: bool,
    pub checks: bool,
    pub info: Vec<String>,
    pub diagnostic: Option<usize>,
    segment: usize,
    matches: Vec<Id>,
    hit: usize,
}
impl Browser {
    pub fn new(title: String, lang: Lang, s: &FileSession) -> Self {
        let report = s.report();
        let mut result = Self {
            lang,
            title,
            tree: Tree::new(&report.data),
            row: 0,
            cursor: 0,
            focus: Focus::Fields,
            cols: 8,
            page: 8,
            top: 0,
            prompt: None,
            picker: None,
            buffer: String::new(),
            message: String::new(),
            help: false,
            checks: false,
            info: Vec::new(),
            diagnostic: None,
            segment: 0,
            matches: vec![],
            hit: 0,
        };
        if report.data.status == "needs_selection" {
            result.choose(s)
        }
        if !report.diagnostics.is_empty() {
            result.diagnostic = Some(0)
        }
        result.follow(&report.data);
        result
    }
    pub fn selected<'a>(&self, d: &'a Inspection) -> Option<&'a Node> {
        self.tree
            .visible
            .get(self.row)
            .and_then(|(id, _)| d.node(*id))
    }
    fn follow(&mut self, d: &Inspection) {
        self.segment = 0;
        if let Some(f) = self.selected(d)
            && let Some(span) = f.spans.first().filter(|s| s.len != 0)
        {
            self.cursor = span.offset
        }
    }
    pub fn show(&mut self, d: &Inspection, id: Id, follow: bool) {
        let mut current = id;
        let mut dirty = false;
        while let Some(f) = d.node(current) {
            current = f.parent;
            dirty |= self.tree.folded.remove(&current);
        }
        if dirty {
            self.tree.refresh()
        }
        if let Some(&i) = self.tree.positions.get(id as usize)
            && i != usize::MAX
        {
            self.row = i;
            if follow {
                self.follow(d);
            }
        }
    }
    fn jump(&mut self, d: &Inspection, pos: u64) {
        self.jump_bit(d, pos, None);
    }
    fn jump_bit(&mut self, d: &Inspection, pos: u64, bit: Option<u8>) {
        self.focus = Focus::Hex;
        self.cursor = pos.min(d.size.saturating_sub(1));
        let hits = d.locate(self.cursor, bit);
        if let Some(f) = hits.iter().min_by_key(|n| {
            let width = n
                .spans
                .iter()
                .chain(&n.key_span)
                .filter(|s| s.contains(self.cursor, bit))
                .map(|s| {
                    if s.width != 0 {
                        s.width as u64
                    } else {
                        s.len.saturating_mul(8)
                    }
                })
                .min()
                .unwrap_or(u64::MAX);
            (width, matches!(n.kind, "struct" | "array"), n.spans.len())
        }) {
            self.show(d, f.id, false);
            self.segment = f
                .spans
                .iter()
                .position(|s| s.contains(self.cursor, bit))
                .unwrap_or(0);
        }
        if let Some(bit) = bit {
            self.message = format!(
                "0x{:X} · MSB {}  ·  {} {}",
                self.cursor,
                bit,
                hits.len(),
                self.lang.t("fields", "个字段")
            );
        }
    }
    fn choose(&mut self, s: &FileSession) {
        self.message.clear();
        let fresh;
        let detection = if let Some(d) = s.report().data.detection.as_ref() {
            d
        } else {
            match prism::Registry::embedded().probe(s.source(), s.limits()) {
                Ok(d) => {
                    fresh = d;
                    &fresh
                }
                Err(err) => {
                    self.message = printable(&err.to_string());
                    return;
                }
            }
        };
        self.picker = Some(Picker::new(detection));
    }
    fn ask(&mut self, p: Prompt) {
        self.prompt = Some(p);
        self.buffer.clear();
        self.message.clear()
    }
    fn next_hit(&mut self, d: &Inspection, delta: isize) {
        if self.matches.is_empty() {
            self.message = self.lang.t("No matches", "无匹配结果").into();
            return;
        }
        self.hit = (self.hit as isize + delta).rem_euclid(self.matches.len() as isize) as usize;
        self.show(d, self.matches[self.hit], true);
        self.focus = Focus::Fields;
        self.message = format!(
            "{}  {}/{}",
            self.lang.t("Match", "匹配"),
            self.hit + 1,
            self.matches.len()
        )
    }
    fn export(&self, s: &FileSession, path: &str) -> io::Result<()> {
        let encoding = if path.ends_with(".ndjson") {
            Encoding::Ndjson
        } else {
            Encoding::Json
        };
        let file = OpenOptions::new().create_new(true).write(true).open(path)?;
        let mut writer = io::BufWriter::new(file);
        s.report().export(
            &mut writer,
            encoding,
            Projection::Full,
            Some(&self.title),
            true,
        )?;
        writer.flush()
    }
    fn submit(&mut self, p: Prompt, s: &FileSession) -> Action {
        let input = std::mem::take(&mut self.buffer);
        let text = input.trim();
        let d = &s.report().data;
        self.prompt = None;
        if text.is_empty() {
            return Action::Stay;
        }
        match p {
            Prompt::Goto => {
                let (pos, bit) = text
                    .split_once(':')
                    .map_or((text, None), |(pos, bit)| (pos, Some(bit)));
                match (address(pos), bit.map(str::parse::<u8>).transpose()) {
                    (Ok(pos), Ok(bit)) if pos < d.size && bit.is_none_or(|b| b < 8) => {
                        self.jump_bit(d, pos, bit)
                    }
                    _ => {
                        self.message = self
                            .lang
                            .t(
                                "Use an in-range byte or byte:bit (0–7)",
                                "输入范围内的字节偏移或字节:位 (0–7)",
                            )
                            .into()
                    }
                }
            }
            Prompt::Search => {
                let exact = d.get(text);
                self.matches = if exact.is_empty() {
                    d.search(text).map(|f| f.id).collect()
                } else {
                    exact.iter().map(|f| f.id).collect()
                };
                self.hit = 0;
                self.next_hit(d, 0)
            }
            Prompt::Export => {
                self.message = match self.export(s, text) {
                    Ok(()) => format!("{}  {}", self.lang.t("Saved", "已保存"), printable(text)),
                    Err(e) => format!(
                        "{}  {}",
                        self.lang.t("Export failed", "导出失败"),
                        printable(&e.to_string())
                    ),
                }
            }
            Prompt::Schema => return Action::Schema(text.into()),
        }
        Action::Stay
    }
    pub fn key(&mut self, k: KeyEvent, s: &FileSession) -> Action {
        let d = &s.report().data;
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        if let Some(picker) = &mut self.picker {
            match k.code {
                KeyCode::Esc => self.picker = None,
                KeyCode::Char('q') if picker.filter.is_empty() => return Action::Quit,
                KeyCode::Char('s') if picker.filter.is_empty() => {
                    self.picker = None;
                    self.ask(Prompt::Schema);
                }
                KeyCode::F(2) => {
                    self.lang = if self.lang == Lang::En {
                        Lang::Zh
                    } else {
                        Lang::En
                    };
                }
                code => {
                    let action = picker.key(code);
                    if !matches!(action, Action::Stay) {
                        self.picker = None;
                    }
                    return action;
                }
            }
            return Action::Stay;
        }
        if let Some(prompt) = self.prompt {
            match k.code {
                KeyCode::Esc => {
                    self.prompt = None;
                    self.buffer.clear()
                }
                KeyCode::Backspace => {
                    self.buffer.pop();
                }
                KeyCode::Enter => return self.submit(prompt, s),
                KeyCode::Char(c) if !c.is_control() && self.buffer.len() < 4096 => {
                    self.buffer.push(c)
                }
                _ => {}
            }
            return Action::Stay;
        }
        if self.help || self.checks || !self.info.is_empty() {
            if matches!(
                k.code,
                KeyCode::Esc | KeyCode::Char('?' | 'v' | 'q' | 'p') | KeyCode::Enter
            ) {
                self.help = false;
                self.checks = false;
                self.info.clear();
                self.top = 0;
            } else if self.checks || !self.info.is_empty() {
                let count = if self.checks {
                    d.checks().len() + s.report().diagnostics.len()
                } else {
                    self.info.len()
                };
                let delta = match k.code {
                    KeyCode::Up | KeyCode::Char('k') => -1,
                    KeyCode::Down | KeyCode::Char('j') => 1,
                    KeyCode::PageUp => -(self.page as isize),
                    KeyCode::PageDown => self.page as isize,
                    _ => 0,
                };
                self.top = self
                    .top
                    .saturating_add_signed(delta)
                    .min(count.saturating_sub(1))
            }
            return Action::Stay;
        }
        self.message.clear();
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return Action::Quit,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('p') => {
                self.info = self.profile(s);
                self.top = 0;
            }
            KeyCode::Char('a') if d.usage.lazy_count > 0 => return Action::ExpandAll,
            KeyCode::Char('v') => {
                self.checks = true;
                self.top = 0;
            }
            KeyCode::Char('i') => {
                self.lang = if self.lang == Lang::En {
                    Lang::Zh
                } else {
                    Lang::En
                }
            }
            KeyCode::Char('/') => self.ask(Prompt::Search),
            KeyCode::Char('g') => self.ask(Prompt::Goto),
            KeyCode::Char('e') => self.ask(Prompt::Export),
            KeyCode::Char('s') => self.ask(Prompt::Schema),
            KeyCode::Char('f') => self.choose(s),
            KeyCode::Char('n') => self.next_hit(d, 1),
            KeyCode::Char('N') => self.next_hit(d, -1),
            KeyCode::Char('d') => {
                let errors = &s.report().diagnostics;
                if !errors.is_empty() {
                    let i = self.diagnostic.map_or(0, |n| (n + 1) % errors.len());
                    self.diagnostic = Some(i);
                    self.jump(d, errors[i].offset);
                    if errors[i].field != 0 {
                        self.show(d, errors[i].field, false);
                    }
                } else {
                    self.message = self.lang.t("No diagnostics", "无诊断").into()
                }
            }
            KeyCode::Char('x') => {
                if let Some(f) = self.selected(d) {
                    self.segment = (self.segment + 1) % f.spans.len();
                    self.cursor = f.spans[self.segment].offset.min(d.size.saturating_sub(1));
                    self.message = format!(
                        "{}  {}/{}",
                        self.lang.t("Span", "片段"),
                        self.segment + 1,
                        f.spans.len()
                    );
                }
            }
            KeyCode::Char('r') => {
                if let Some(f) = self.selected(d) {
                    self.matches = d
                        .relations(f.id)
                        .map(|l| if l.from == f.id { l.to } else { l.from })
                        .collect::<Vec<_>>();
                    self.hit = 0;
                    self.next_hit(d, 0);
                }
            }
            KeyCode::Tab | KeyCode::BackTab => {
                self.focus = if self.focus == Focus::Fields {
                    Focus::Hex
                } else {
                    Focus::Fields
                }
            }
            key if self.focus == Focus::Hex => {
                let dx = match key {
                    KeyCode::Left | KeyCode::Char('h') => -1,
                    KeyCode::Right | KeyCode::Char('l') => 1,
                    KeyCode::Up | KeyCode::Char('k') => -(self.cols as i64),
                    KeyCode::Down | KeyCode::Char('j') => self.cols as i64,
                    KeyCode::PageUp => -((self.cols * self.page as u64) as i64),
                    KeyCode::PageDown => (self.cols * self.page as u64) as i64,
                    KeyCode::Home => {
                        self.jump(d, 0);
                        return Action::Stay;
                    }
                    KeyCode::End => {
                        self.jump(d, d.size.saturating_sub(1));
                        return Action::Stay;
                    }
                    KeyCode::Enter => {
                        self.focus = Focus::Fields;
                        return Action::Stay;
                    }
                    _ => 0,
                };
                if dx != 0 {
                    self.jump(d, self.cursor.saturating_add_signed(dx))
                }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Enter | KeyCode::Char(' ' | 'h' | 'l') => {
                if let Some(node) = self.selected(d) {
                    let id = node.id;
                    let left = matches!(k.code, KeyCode::Left | KeyCode::Char('h'));
                    let right = matches!(k.code, KeyCode::Right | KeyCode::Char('l'));
                    let children = &self.tree.children[id as usize];
                    if node.kind == "lazy" && !left {
                        return Action::Expand(node.path.clone());
                    }
                    if left && (children.is_empty() || self.tree.folded.contains(&id)) {
                        self.show(d, node.parent, true)
                    } else if right && !children.is_empty() && !self.tree.folded.contains(&id) {
                        self.show(d, children[0], true)
                    } else if !children.is_empty() {
                        if !self.tree.folded.remove(&id) {
                            self.tree.folded.insert(id);
                        }
                        self.tree.refresh();
                    }
                }
            }
            key => {
                let last = self.tree.visible.len().saturating_sub(1);
                self.row = match key {
                    KeyCode::Up | KeyCode::Char('k') => self.row.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => (self.row + 1).min(last),
                    KeyCode::PageUp => self.row.saturating_sub(self.page),
                    KeyCode::PageDown => (self.row + self.page).min(last),
                    KeyCode::Home => 0,
                    KeyCode::End | KeyCode::Char('G') => last,
                    _ => self.row,
                };
                self.follow(d);
            }
        }
        Action::Stay
    }
    fn profile(&self, s: &FileSession) -> Vec<String> {
        let doc = &s.report().data;
        let u = &doc.usage;
        let limits = s.limits();
        let lang = self.lang;
        let mut lines = vec![
            format!(
                "{}   {}",
                lang.t("File · read only · random access", "文件 · 只读 · 随机访问"),
                self.status(s)
            ),
            format!(
                "{}   {} / {}",
                lang.t("Fields", "字段"),
                u.field_count,
                limits.max_fields
            ),
            format!(
                "{}   {} / {} B",
                lang.t("Reads", "读取"),
                u.read,
                limits.max_read
            ),
            format!(
                "{}   {} / {}",
                lang.t("Steps", "步数"),
                u.steps,
                limits.max_steps
            ),
            format!(
                "{}   {} / {} B",
                lang.t("Text", "文本"),
                u.text_bytes,
                limits.max_text
            ),
            format!(
                "{}   {}   ·   {}   {} B",
                lang.t("Depth limit", "深度上限"),
                limits.max_depth,
                lang.t("Decode limit", "解码上限"),
                limits.max_decoded
            ),
            format!(
                "{}   {} / {}",
                lang.t("Diagnostics", "诊断"),
                s.report().diagnostics.len(),
                limits.max_diagnostics
            ),
        ];
        if let Some(detect) = &doc.detection {
            lines.push(format!(
                "{}   {} / {} B",
                lang.t("Probe", "探测"),
                detect.bytes_examined,
                detect.byte_limit
            ));
            for c in &detect.candidates {
                lines.push(format!("  {}  {}  {}", c.format, c.confidence, c.reason));
            }
        }
        if let prism::Reader::Schema(schema) = s.reader() {
            let m = schema.manifest();
            lines.push(format!(
                "{}   {}  ·  {}  ·  {} {}",
                lang.t("Schema", "描述"),
                m.dialect,
                m.entry,
                u.lazy_count,
                lang.t("lazy", "个惰性字段")
            ));
            lines.push(format!("exact  {}", m.exact));
            lines.push(format!("normalized  {}", m.normalized));
            lines.push(format!("compatible  {}", m.compatible));
            for module in &m.modules {
                lines.push(format!("  {}  {}", module.id, &module.sha256[..12]))
            }
            for rule in &m.rules {
                lines.push(format!(
                    "  {}  {}  {}:{}",
                    rule.name, rule.binding, rule.source, rule.line
                ))
            }
        } else if let Some(reader) = doc.format.as_deref().and_then(formats::find) {
            lines.push(format!(
                "{}   {}  ·  {}",
                lang.t("Embedded DSL", "内嵌 DSL"),
                reader.id(),
                lang.t("read / validate / no heap", "读取 / 校验 / 无堆")
            ));
            lines.push(format!("{}  v{}", reader.description, reader.version));
            lines.push(format!("exact  {}", reader.exact));
            for (id, hash) in reader.modules() {
                lines.push(format!("  {id}  {}", &hash[..12]));
            }
        }
        lines
    }
    pub fn status(&self, s: &FileSession) -> String {
        let d = &s.report().data;
        if d.status == "needs_selection" && d.format.is_none() {
            return format!("{} B  ·  {}", d.size, self.lang.t("Raw bytes", "原始字节"));
        }
        format!(
            "{}  ·  {} B  ·  {} {}  ·  {} {}",
            d.format.as_deref().unwrap_or("?"),
            d.size,
            d.fields().len(),
            self.lang.t("fields", "字段"),
            self.lang.t("checks", "校验"),
            state(d.validation, self.lang)
        )
    }
}
