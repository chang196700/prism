use super::{
    FileSession, Lang,
    state::{Browser, Focus, Prompt},
};
use crate::display::{definition, localized, printable, range, state};
use prism::{Node, Source};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

const INK: Color = Color::Rgb(219, 229, 241);
const BG: Color = Color::Rgb(15, 21, 33);
const PANEL: Color = Color::Rgb(22, 30, 45);
const EDGE: Color = Color::Rgb(62, 79, 103);
const MUTED: Color = Color::Rgb(145, 163, 184);
const CYAN: Color = Color::Rgb(95, 218, 211);
const GOLD: Color = Color::Rgb(250, 195, 115);
const CORAL: Color = Color::Rgb(254, 134, 132);
const SEL: Color = Color::Rgb(37, 65, 83);
const VIOLET: Color = Color::Rgb(179, 165, 253);

fn fg(c: Color) -> Style {
    Style::default().fg(c)
}
fn bold(c: Color) -> Style {
    fg(c).add_modifier(Modifier::BOLD)
}
fn panel(title: String, focused: bool) -> Block<'static> {
    let color = if focused { CYAN } else { EDGE };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(fg(color))
        .style(fg(INK).bg(BG))
        .title(Span::styled(
            format!(" {title} "),
            bold(if focused { CYAN } else { MUTED }),
        ))
}
fn clip(s: &str, n: usize) -> String {
    let mut it = s.chars();
    let mut t: String = it.by_ref().take(n).collect();
    if it.next().is_some() {
        t.push('…')
    }
    printable(&t)
}
fn preview(n: &Node, width: usize) -> String {
    if let Some(s) = n.value.as_str() {
        return clip(s, width);
    }
    clip(&n.display_value(), width)
}
fn tree(frame: &mut Frame, area: Rect, b: &Browser, s: &FileSession) {
    let d = &s.report().data;
    let count = b.tree.visible.len();
    let h = area.height.saturating_sub(2) as usize;
    let start = b.row.saturating_sub(h / 2).min(count.saturating_sub(h));
    let lines: Vec<Line> = b
        .tree
        .visible
        .iter()
        .enumerate()
        .skip(start)
        .take(h)
        .filter_map(|(i, &(id, depth))| {
            let field = d.node(id)?;
            let indent = "  ".repeat((depth as usize).min(14));
            let mark = if field.kind == "lazy" {
                "◇ "
            } else if b.tree.children[id as usize].is_empty() {
                "  "
            } else if b.tree.folded.contains(&id) {
                "▸ "
            } else {
                "▾ "
            };
            let color = if field.computed {
                VIOLET
            } else if i == b.row {
                CYAN
            } else {
                INK
            };
            let value = field.label.as_deref().map_or_else(
                || preview(field, area.width as usize),
                |label| clip(label, area.width as usize),
            );
            let content = vec![
                Span::styled(indent, fg(MUTED)),
                Span::styled(mark, fg(CYAN)),
                Span::styled(clip(&field.name, area.width as usize), fg(color)),
                Span::styled(
                    format!("  {value}"),
                    fg(if field.kind == "bytes" { MUTED } else { GOLD }),
                ),
            ];
            Some(Line::from(content).style(if i == b.row { fg(INK).bg(SEL) } else { fg(INK) }))
        })
        .collect();
    let title = format!(
        "{}  {}/{}",
        b.lang.t("Fields", "字段树"),
        (b.row + 1).min(count),
        count
    );
    frame.render_widget(
        Paragraph::new(lines).block(panel(title, b.focus == Focus::Fields)),
        area,
    );
}
fn bytes(frame: &mut Frame, area: Rect, b: &mut Browser, s: &FileSession) {
    let d = &s.report().data;
    let width = area.width.saturating_sub(2) as usize;
    let addr = format!("{:X}", d.size).len().max(8);
    let space = width.saturating_sub(addr + 3);
    let cols = if space >= 64 {
        16
    } else if space >= 48 {
        12
    } else if space >= 24 {
        8
    } else if space >= 12 {
        4
    } else {
        1
    };
    let ascii = space >= cols * 4;
    b.cols = cols as u64;
    let height = area.height.saturating_sub(3) as usize;
    let rows = d.size.div_ceil(b.cols);
    let base = (b.cursor / b.cols)
        .saturating_sub(height as u64 / 2)
        .min(rows.saturating_sub(height as u64))
        * b.cols;
    let len = d.size.saturating_sub(base).min((height * cols) as u64) as usize;
    let mut data = vec![0; len];
    let mut lines = vec![];
    if let Err(fault) = s
        .source()
        .verify()
        .and_then(|_| s.source().read_at(base, &mut data))
    {
        lines.push(Line::styled(
            localized(fault.code, fault.message, b.lang),
            fg(CORAL),
        ));
    } else {
        let header = (0..cols).map(|i| format!("{i:02X} ")).collect::<String>();
        lines.push(Line::styled(
            format!("{}{header}", " ".repeat(addr + 2)),
            fg(MUTED),
        ));
        let selected = b.selected(d);
        let mut marked = vec![false; len];
        if let Some(n) = selected {
            for r in n.spans.iter().chain(&n.key_span) {
                let from = r.offset.saturating_sub(base).min(len as u64) as usize;
                let stop = r.end().saturating_sub(base).min(len as u64) as usize;
                if from < stop {
                    marked[from..stop].fill(true)
                }
            }
        }
        for (i, row) in data.chunks(cols).enumerate() {
            let pos = base + (i * cols) as u64;
            let active = b.cursor >= pos && b.cursor - pos < cols as u64;
            let mut parts = vec![Span::styled(
                format!("{pos:0addr$X}  "),
                fg(if active { CYAN } else { MUTED }),
            )];
            let mut chars = vec![];
            for (j, &v) in row.iter().enumerate() {
                let at = pos + j as u64;
                let style = if b.cursor == at && b.focus == Focus::Hex {
                    bold(BG).bg(GOLD)
                } else if marked[i * cols + j] {
                    bold(CYAN).bg(SEL)
                } else if v == 0 {
                    fg(MUTED)
                } else {
                    fg(INK)
                };
                parts.push(Span::styled(format!("{v:02X}"), style));
                parts.push(Span::raw(" "));
                if ascii {
                    chars.push(Span::styled(
                        if (32..=126).contains(&v) {
                            (v as char).to_string()
                        } else {
                            "·".to_owned()
                        },
                        style,
                    ))
                }
            }
            if ascii {
                parts.push(Span::raw(" ".repeat((cols - row.len()) * 3 + 1)));
                parts.extend(chars)
            }
            lines.push(Line::from(parts));
        }
    }
    let title = format!("Hex  ·  0x{:X}", b.cursor);
    frame.render_widget(
        Paragraph::new(lines).block(panel(title, b.focus == Focus::Hex)),
        area,
    )
}
fn details(frame: &mut Frame, area: Rect, b: &Browser, s: &FileSession) {
    let d = &s.report().data;
    let lang = b.lang;
    let mut lines = vec![];
    if let Some(n) = b.selected(d) {
        let label = n
            .label
            .as_ref()
            .map(|s| format!(" ({})", clip(s, 80)))
            .unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled(format!(" #{}  ", n.id), fg(MUTED)),
            Span::styled(clip(&n.path, area.width as usize), bold(CYAN)),
            Span::styled(
                format!("  ·  {}  {}  ", n.kind, n.endian.unwrap_or("")),
                fg(MUTED),
            ),
            Span::styled(
                format!("{}{label}", preview(n, area.width as usize)),
                fg(GOLD),
            ),
        ]));
        let relation = d
            .relations(n.id)
            .take(4)
            .map(|e| format!(" #{} {} #{}", e.from, e.relation, e.to))
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(Line::from(vec![
            Span::styled(format!(" {}  ", lang.t("Source", "来源")), fg(MUTED)),
            Span::styled(range(n), fg(INK)),
            Span::styled(format!("  {relation}"), fg(VIOLET)),
        ]));
    } else {
        lines.push(Line::styled(
            lang.t(" No parsed fields", " 暂无解析字段"),
            fg(MUTED),
        ));
    }
    if let Some(e) = b.diagnostic.and_then(|i| s.report().diagnostics.get(i)) {
        lines.push(Line::styled(
            format!(
                " {} [{}]  0x{:X}  {}{}",
                state(e.severity, lang),
                e.code,
                e.offset,
                localized(&e.code, &e.message, lang),
                definition(e, lang)
            ),
            fg(if e.severity == "error" { CORAL } else { GOLD }),
        ))
    } else {
        lines.push(Line::styled(
            format!(
                " {} {}   ·   {} {}   ·   {} {}   ·   {} {}",
                d.checks().len(),
                lang.t("checks", "项校验"),
                d.usage.lazy_count,
                lang.t("lazy", "个惰性字段"),
                d.usage.read,
                lang.t("bytes read", "读取字节"),
                d.usage.steps,
                lang.t("steps", "步")
            ),
            fg(MUTED),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel(lang.t("Inspector", "字段详情").to_owned(), false)),
        area,
    )
}
fn popup(frame: &mut Frame, area: Rect, title: &str, lines: Vec<Line<'_>>) {
    let w = area.width.saturating_sub(4).min(88);
    let h = area
        .height
        .saturating_sub(4)
        .min((lines.len() + 2).min(u16::MAX as usize) as u16);
    let rect = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines).block(panel(title.to_owned(), true)),
        rect,
    )
}
fn overlay(frame: &mut Frame, area: Rect, b: &Browser, s: &FileSession) {
    let lang = b.lang;
    let d = &s.report().data;
    if b.help {
        let entries = [
            (
                "p",
                "Source, budgets and schema versions",
                "数据源、预算和描述版本",
            ),
            ("a", "Expand all lazy fields", "展开所有惰性字段"),
            ("↑ ↓  j k", "Move selection", "移动选择"),
            (
                "← →  Enter",
                "Collapse, open or load a lazy field",
                "收起、展开或读取惰性字段",
            ),
            (
                "Tab",
                "Switch between fields and bytes",
                "切换字段树和字节视图",
            ),
            (
                "/  n N",
                "Search by path or text, next / previous",
                "查询路径或内容，后一个或前一个",
            ),
            (
                "g  x",
                "Go to byte or byte:bit, next span",
                "跳转字节或字节:位、切换来源片段",
            ),
            (
                "r",
                "Follow relations, n / N to cycle",
                "跳转关联字段，n / N 切换",
            ),
            (
                "d  v",
                "Next diagnostic, validation list",
                "下一条诊断、查看校验项",
            ),
            (
                "f  s",
                "Choose a reader or open a schema",
                "选择格式或加载描述",
            ),
            (
                "e",
                "Export a new .json or .ndjson file",
                "导出新的 JSON 或 NDJSON 文件",
            ),
            ("i", "English / 简体中文", "简体中文或英文"),
            ("?  Esc  q", "Help, back, quit", "帮助、返回、退出"),
        ];
        popup(
            frame,
            area,
            lang.t("Keys", "快捷键"),
            entries
                .iter()
                .map(|(k, en, zh)| {
                    Line::from(vec![
                        Span::styled(format!("  {k:<14}"), bold(CYAN)),
                        Span::raw(lang.t(en, zh)),
                    ])
                })
                .collect(),
        )
    } else if !b.info.is_empty() {
        let lines = b
            .info
            .iter()
            .skip(b.top)
            .take(area.height.saturating_sub(6) as usize)
            .map(|text| Line::styled(format!("  {}", clip(text, 84)), fg(INK)))
            .collect();
        popup(
            frame,
            area,
            lang.t("Inspection  ↑ ↓  Esc", "检查信息  ↑ ↓  Esc"),
            lines,
        )
    } else if b.checks {
        let errors = s.report().diagnostics.iter().map(|e| {
            Line::styled(
                format!(
                    "  [{}] @{}  {}{}",
                    e.code,
                    e.offset,
                    localized(&e.code, &e.message, lang),
                    definition(e, lang)
                ),
                fg(CORAL),
            )
        });
        let checks = d.checks().iter().map(|c| {
            let path = d.node(c.field).map_or("$", |n| n.path.as_str());
            let name = match (s.reader(), c.rule_index) {
                (prism::Reader::Schema(schema), Some(idx)) => schema
                    .manifest()
                    .rules
                    .get(idx as usize)
                    .map_or(c.name.as_str(), |r| r.name.as_str()),
                _ => c.name.as_str(),
            };
            Line::styled(
                format!(
                    "  {}  {:<24}  {}",
                    if c.passed { "✓" } else { "×" },
                    clip(name, 24),
                    clip(path, 64)
                ),
                fg(if c.passed { CYAN } else { CORAL }),
            )
        });
        let mut lines = errors
            .chain(checks)
            .skip(b.top)
            .take(area.height.saturating_sub(6) as usize)
            .collect::<Vec<_>>();
        if lines.is_empty() {
            lines.push(Line::raw(lang.t(" No checks available", " 无可用校验项")))
        }
        popup(
            frame,
            area,
            lang.t("Validation  ↑ ↓  Esc", "校验  ↑ ↓  Esc"),
            lines,
        )
    }
}

pub fn render(frame: &mut Frame, b: &mut Browser, s: &FileSession) {
    let area = frame.area();
    let lang = b.lang;
    frame.render_widget(Block::default().style(fg(INK).bg(BG)), area);
    if area.width < 42 || area.height < 10 {
        frame.render_widget(
            Paragraph::new(lang.t(
                "Prism · resize terminal  q quit",
                "Prism · 请扩大终端  q 退出",
            ))
            .style(fg(GOLD)),
            area,
        );
        return;
    }
    let detail_height = if area.height >= 16 { 5 } else { 0 };
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(4),
        Constraint::Length(detail_height),
        Constraint::Length(1),
    ])
    .split(area);
    let header = Line::from(vec![
        Span::styled(" ◈ PRISM ", bold(BG).bg(CYAN)),
        Span::styled(
            format!("  {}  ", clip(&b.title, (area.width / 3) as usize)),
            bold(INK),
        ),
        Span::styled(format!("  {}", b.status(s)), fg(MUTED)),
    ]);
    frame.render_widget(Paragraph::new(header).style(fg(INK).bg(PANEL)), rows[0]);
    if let Some(picker) = &mut b.picker {
        choices(
            frame,
            Rect::new(area.x, area.y + 1, area.width, area.height - 1),
            picker,
            lang,
        );
        return;
    }
    let wide = area.width >= 76;
    let main = Layout::default()
        .direction(if wide {
            Direction::Horizontal
        } else {
            Direction::Vertical
        })
        .constraints([
            Constraint::Percentage(if wide { 41 } else { 50 }),
            Constraint::Min(4),
        ])
        .split(rows[1]);
    b.page = main[0].height.saturating_sub(2).max(1) as usize;
    tree(frame, main[0], b, s);
    bytes(frame, main[1], b, s);
    if detail_height > 0 {
        details(frame, rows[2], b, s)
    }
    let footer = if let Some(p) = b.prompt {
        let title = match p {
            Prompt::Search => lang.t("Search", "查询"),
            Prompt::Export => lang.t("New file", "新文件"),
            Prompt::Goto => lang.t("Byte or byte:bit", "字节或字节:位"),
            Prompt::Schema => lang.t("Schema path", "描述文件"),
        };
        format!(" {title}  › {}▏", printable(&b.buffer))
    } else if !b.message.is_empty() {
        format!(" {}", b.message)
    } else {
        lang.t(
            " Tab switch   / find   g offset   x span   f format   v checks   e export   ? keys   q quit",
            " Tab 切换   / 搜索   g 定位   x 片段   f 格式   v 校验   e 导出   ? 帮助   q 退出",
        )
        .to_owned()
    };
    frame.render_widget(
        Paragraph::new(footer).style(fg(if b.prompt.is_some() { GOLD } else { CYAN }).bg(PANEL)),
        rows[3],
    );
    overlay(frame, area, b, s)
}

pub fn progress(frame: &mut Frame, p: &prism::Progress, lang: Lang) {
    let area = frame.area();
    let label = format!(
        "◈  PRISM    {}  ·  {} B  ·  {} {}   [Esc]",
        lang.t("Inspecting", "正在检查"),
        p.read(),
        p.fields(),
        lang.t("fields", "字段")
    );
    frame.render_widget(Block::default().style(fg(INK).bg(BG)), area);
    frame.render_widget(
        Paragraph::new(label)
            .alignment(Alignment::Center)
            .style(bold(CYAN)),
        Rect::new(0, area.height / 2, area.width, 1),
    )
}

fn choices(frame: &mut Frame, area: Rect, picker: &mut super::picker::Picker, lang: Lang) {
    let width = area.width.saturating_sub(2).min(94);
    let height = area
        .height
        .min((picker.items.len() + 10).min(u16::MAX as usize) as u16);
    let card = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let caption = lang.t("Choose format", "选择格式");
    let block = panel(caption.to_owned(), true);
    let inside = block.inner(card);
    frame.render_widget(block, card);
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(2),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(inside);
    let summary = if picker.detected == 0 {
        lang.t(
            "No matching signature · select a format",
            "没有匹配的签名，请选择格式",
        )
        .to_owned()
    } else {
        format!(
            "{} {}  ·  {}",
            lang.t("Matches", "匹配数量"),
            picker.detected,
            lang.t("Select a format to inspect", "选择格式后开始解析")
        )
    };
    frame.render_widget(
        Paragraph::new(format!(" {summary}")).style(fg(GOLD)),
        rows[0],
    );
    let current = if picker.visible.is_empty() {
        0
    } else {
        picker.selected + 1
    };
    let filter = Line::from(vec![
        Span::styled(format!(" {current}/{}  ", picker.visible.len()), fg(MUTED)),
        Span::styled(lang.t("Name or number  › ", "名称或序号  › "), fg(INK)),
        Span::styled(format!("{}▏", clip(&picker.filter, 40)), bold(CYAN)),
    ]);
    frame.render_widget(Paragraph::new(filter).style(fg(INK).bg(PANEL)), rows[1]);

    let mut lines = Vec::new();
    let mut selected_line = 0;
    let mut section = None;
    for (position, index) in picker.visible.iter().copied().enumerate() {
        let item = &picker.items[index];
        let group = if item.candidate.is_some() {
            lang.t("Detected", "推断候选")
        } else if item.schema {
            lang.t("Kaitai Struct", "内嵌 KSY")
        } else if picker.detected == 0 {
            lang.t("All formats", "全部格式")
        } else {
            lang.t("Other formats", "其他格式")
        };
        if section != Some(group) {
            lines.push(Line::styled(format!("  {group}"), bold(CYAN)));
            section = Some(group);
        }
        let active = picker.selected == position;
        if active {
            selected_line = lines.len();
        }
        let marker = if active { "›" } else { " " };
        let mut parts = vec![
            Span::styled(
                format!(" {marker} {:>2}  ", index + 1),
                if active { bold(CYAN) } else { fg(MUTED) },
            ),
            Span::styled(
                format!("{:<17}", item.selector),
                if active { bold(INK) } else { fg(INK) },
            ),
        ];
        if let Some(c) = &item.candidate {
            let confidence = match c.confidence {
                "high" => lang.t("high", "高"),
                "medium" => lang.t("medium", "中"),
                _ => lang.t("low", "低"),
            };
            parts.push(Span::styled(
                format!(" {confidence}   {}", clip(&c.reason, 60)),
                fg(GOLD),
            ));
        } else {
            let kind = if item.schema {
                "KSY"
            } else if item.manual {
                lang.t("manual", "手动")
            } else {
                lang.t("no match", "未命中")
            };
            parts.push(Span::styled(
                format!(" {kind:<12} {}", item.aliases.join("  ")),
                fg(if item.schema { VIOLET } else { MUTED }),
            ));
        }
        let line = Line::from(parts);
        lines.push(if active {
            line.style(fg(INK).bg(SEL))
        } else {
            line
        });
    }
    if lines.is_empty() {
        lines.push(Line::styled(
            lang.t("  No results · Backspace to edit", "  无匹配项，按退格修改"),
            fg(CORAL),
        ));
    }
    let page = rows[2].height as usize;
    picker.page = page.saturating_sub(1).max(1);
    let first = selected_line
        .saturating_sub(page / 2)
        .min(lines.len().saturating_sub(page));
    frame.render_widget(
        Paragraph::new(lines.into_iter().skip(first).take(page).collect::<Vec<_>>()),
        rows[2],
    );
    frame.render_widget(
        Paragraph::new(lang.t(
            " ↑ ↓ move    Enter open    Esc cancel    PgUp/PgDn page",
            " ↑ ↓ 选择    Enter 打开    Esc 取消    PgUp/PgDn 翻页",
        ))
        .style(fg(CYAN).bg(PANEL)),
        rows[3],
    );
    frame.render_widget(
        Paragraph::new(lang.t(
            " s schema    F2 language   q quit",
            " s 加载描述  F2 切换语言   q 退出",
        ))
        .style(fg(MUTED)),
        rows[4],
    );
}
