use crate::args::{Lang, Options, Output};
use prism::{Detection, Diagnostic, Encoding, Node, Projection, REPORT_VERSION, Report};
use std::io::{self, Write};

/// Never let untrusted names, file paths or diagnostics inject terminal commands.
pub fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
            out.extend(c.escape_default());
        } else {
            out.push(c)
        }
    }
    out
}
pub fn range(node: &Node) -> String {
    let mut text = node
        .spans
        .iter()
        .take(8)
        .map(|s| {
            let mut a = format!(
                "{}[{}, {})",
                if s.approximate { "≈" } else { "" },
                s.offset,
                s.end()
            );
            if s.width != 0 {
                a.push_str(&format!(
                    " {}{}+{}",
                    if s.lsb { "lsb" } else { "msb" },
                    s.bit,
                    s.width
                ))
            }
            a
        })
        .collect::<Vec<_>>()
        .join(" + ");
    if node.spans.len() > 8 {
        text.push_str(" + …")
    }
    if let Some(m) = &node.logical {
        text.push_str(&format!(
            " {}[{}, {})",
            m.transform,
            m.span.offset,
            m.span.end()
        ))
    }
    text
}
pub fn localized<'a>(code: &str, msg: &'a str, lang: Lang) -> &'a str {
    if lang == Lang::En {
        return msg;
    }
    match code {
        "input.overflow" => "偏移、长度或算术运算溢出",
        "field.id" | "field.parent" => "引用了不存在的字段",
        "field.width" => "字段宽度无效",
        "field.token" => "原始字段内容不合法",
        "schema.arithmetic" => "算术运算越界或除数为零",
        "schema.cycle" => "按需实例存在循环引用",
        "schema.encoding" => "文本编码无效或未受支持",
        "schema.endian" => "没有可用的字节序",
        "schema.enum" => "未知枚举常量",
        "schema.index" => "下标越界",
        "schema.progress" => "重复项没有消耗输入",
        "schema.size" => "长度或位置超出范围",
        "schema.type" => "表达式类型不匹配",
        "input.truncated" => "输入意外结束",
        "input.io" => "无法读取输入文件",
        "input.kind" => "仅支持普通文件和内存缓冲区",
        "input.changed" => "检查期间文件已改变，请重新打开",
        "format.unknown" => {
            "未匹配到格式签名，请指定 --format <ID> 或 --schema <文件>，可用 prism formats 查看可选格式"
        }
        "format.ambiguous" => "检测到多个候选，请用 --format 指定",
        "format.unsupported" => "未注册该格式",
        "query.missing" => "没有匹配字段",
        "limit.exceeded" => "资源用量已达上限",
        "schema.valid" => "字段未通过描述中的校验",
        "schema.contents" => "固定字节不匹配",
        "schema.zlib" => "压缩数据损坏或不完整",
        "schema.reference" => "描述引用无效",
        "rule.require" => "外置或内嵌校验规则未通过",
        "task.cancelled" => "已取消检查",
        "validation.incomplete" => "校验所需的信息或检查项不完整",
        "layout.code" => "描述指令或参数无效",
        "layout.parameter" => "未知或重复的描述参数",
        "layout.unset" => "读取了未初始化的描述变量",
        "layout.progress" => "描述循环未前进",
        "layout.attempt" => "不能嵌套使用错误恢复边界",
        "layout.hexstr" => "十六进制文本及分组上限为 64 字节",
        "layout.radix" => "进制或数字位数无效",
        "layout.text" => "文本必须为 256 字节以内的有效 UTF-8",
        _ => include_str!("../../../formats/zh-CN.tsv")
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find_map(|(key, value)| (key == code).then_some(value))
            .unwrap_or(msg),
    }
}
pub fn state(s: &str, lang: Lang) -> &str {
    if lang == Lang::En {
        return s;
    }
    match s {
        "ok" => "完成",
        "partial" => "部分结果",
        "limited" => "超限",
        "cancelled" => "已取消",
        "invalid" => "无效",
        "failed" => "失败",
        "passed" => "通过",
        "unchecked" => "未校验",
        "needs_selection" => "请指定格式",
        "incomplete" => "不完整",
        "not_found" => "没有匹配项",
        "error" => "错误",
        "warning" => "警告",
        "info" => "提示",
        _ => s,
    }
}
pub fn definition(d: &Diagnostic, lang: Lang) -> String {
    d.definition.as_ref().map_or_else(String::new, |loc| {
        format!(
            "  ({} {}:{}:{})",
            lang.t("definition", "定义"),
            printable(loc.source.as_deref().unwrap_or("?")),
            loc.line,
            loc.column
        )
    })
}
pub fn diagnostic(opts: &Options, source: &str, d: &Diagnostic, detection: Option<&Detection>) {
    let mut err = io::stderr().lock();
    let matches = detection.filter(|_| d.code == "format.ambiguous");
    let unknown_hint =
        "Specify --format <ID> or --schema <FILE>. Run prism formats to list choices";
    if opts.output != Output::Text {
        let mut line = serde_json::json!({
            "type":"diagnostic","version":REPORT_VERSION,"source":source,"data":d
        });
        if let Some(found) = matches {
            line["candidates"] = serde_json::json!(found.candidates);
            line["hint"] = "Specify one with --format <ID>".into();
        } else if d.code == "format.unknown" {
            line["hint"] = unknown_hint.into();
        }
        let _ = writeln!(err, "{line}");
        return;
    }
    if let Some(found) = matches {
        let choices = found
            .candidates
            .iter()
            .map(|c| format!("--format {}", printable(&c.format)))
            .collect::<Vec<_>>()
            .join("  ");
        let _ = writeln!(
            err,
            "{}  [format.ambiguous]  {}  {}",
            printable(source),
            opts.lang.t(
                "Multiple matches. Choose one with",
                "匹配到多种格式，请指定其中一种"
            ),
            choices
        );
    } else if d.code == "format.unknown" && opts.lang == Lang::En {
        let _ = writeln!(
            err,
            "{}  [format.unknown]  No matching signature. {unknown_hint}",
            printable(source)
        );
    } else if d.code.starts_with("format.") {
        let _ = writeln!(
            err,
            "{}  [{}]  {}",
            printable(source),
            d.code,
            printable(localized(&d.code, &d.message, opts.lang))
        );
    } else {
        let location = definition(d, opts.lang);
        let _ = writeln!(
            err,
            "{}  {} [{}] @ 0x{:x}  {}{location}",
            printable(source),
            state(d.severity, opts.lang),
            d.code,
            d.offset,
            printable(localized(&d.code, &d.message, opts.lang))
        );
    }
}

pub fn candidates(out: &mut dyn Write, d: &Detection, lang: Lang) -> io::Result<()> {
    writeln!(
        out,
        "{}  {} / {} B",
        lang.t("Probe", "探测"),
        d.bytes_examined,
        d.byte_limit
    )?;
    for c in &d.candidates {
        writeln!(
            out,
            "  {:14} {:8} {}",
            printable(&c.format),
            c.confidence,
            printable(&c.reason)
        )?
    }
    Ok(())
}
fn row(out: &mut dyn Write, f: &Node) -> io::Result<()> {
    let label = f
        .label
        .as_ref()
        .map(|s| format!(" ({})", printable(s)))
        .unwrap_or_default();
    writeln!(
        out,
        "  {:<31} {:<11} {:<21} {}{}",
        printable(&f.path),
        f.kind,
        range(f),
        printable(&f.display_value()),
        label
    )
}
pub fn output(
    opts: &Options,
    out: &mut dyn Write,
    src: &str,
    report: &Report,
    view: Projection<'_>,
    plain: bool,
) -> io::Result<u8> {
    let d = &report.data;
    for error in &report.diagnostics {
        diagnostic(opts, src, error, d.detection.as_ref())
    }
    let exit = if matches!(view, Projection::Validation) {
        report.validation_exit()
    } else {
        report.exit_code
    };
    if exit != report.exit_code && report.diagnostics.is_empty() {
        diagnostic(
            opts,
            src,
            &Diagnostic::fatal(prism::Fault::new(
                prism::Category::Unsupported,
                "validation.incomplete",
                0,
                "no complete validation available",
            )),
            None,
        );
    }
    if opts.output != Output::Text {
        let encoding = if opts.output == Output::Json {
            Encoding::Json
        } else {
            Encoding::Ndjson
        };
        report.export(out, encoding, view, Some(src), false)?;
        return Ok(exit);
    }
    if d.status == "needs_selection" {
        return Ok(exit);
    }
    let lang = opts.lang;
    if let Projection::Selected(nodes) = view {
        for f in nodes {
            if plain && !matches!(f.kind, "array" | "struct") {
                writeln!(out, "{}", printable(&f.display_value()))?
            } else {
                row(out, f)?
            }
        }
        return Ok(exit);
    }
    writeln!(
        out,
        "{}  ·  {}  ·  {} B  ·  {}  ·  {} {}",
        printable(src),
        d.format.as_deref().unwrap_or("?"),
        d.size,
        state(d.status, lang),
        d.usage.field_count,
        lang.t("fields", "个字段")
    )?;
    if matches!(view, Projection::Full) {
        for f in d.fields() {
            row(out, f)?
        }
        for link in d.links() {
            if let (Some(a), Some(b)) = (d.node(link.from), d.node(link.to)) {
                writeln!(
                    out,
                    "  {}  ── {} →  {}",
                    printable(&a.path),
                    link.relation,
                    printable(&b.path)
                )?
            }
        }
    }
    writeln!(
        out,
        "{}  {}  ·  {} {}  ·  {} {}  ·  {} {}",
        lang.t("Validation", "校验"),
        state(d.validation, lang),
        d.checks().len(),
        lang.t("checks", "项检查"),
        d.usage.error_count,
        lang.t("errors", "个错误"),
        d.usage.warning_count,
        lang.t("warnings", "个警告")
    )?;
    Ok(exit)
}
