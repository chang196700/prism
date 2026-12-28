//! Thin in-process clients. All parsing, lookup, mapping, and machine serialization
//! go through the same SDK used by other applications.
#![forbid(unsafe_code)]
mod args;
mod display;
#[cfg(feature = "tui")]
mod tui;

use args::{Cli, Command, Options, Output};
use clap::Parser as _;
use display::{diagnostic, printable};
use prism::{
    Diagnostic, Fault, FileSource, Inspection, Memory, Parser as _, Projection, REPORT_VERSION,
    Reader, Report, Source,
};
use serde_json::json;
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

struct Problem {
    exit: u8,
    code: &'static str,
    message: String,
}
impl Problem {
    fn usage(msg: &str) -> Self {
        Self {
            exit: 2,
            code: "cli.usage",
            message: msg.into(),
        }
    }
    fn report(&self, output: Output) {
        let mut err = io::stderr().lock();
        if output == Output::Text {
            let _ = writeln!(err, "prism [{}]  {}", self.code, printable(&self.message));
        } else {
            let _ = writeln!(
                err,
                "{}",
                json!({"version":REPORT_VERSION,"type":"diagnostic","data":{
                "category":self.exit,"code":self.code,"message":self.message,"severity":"error"}})
            );
        }
    }
}
impl From<io::Error> for Problem {
    fn from(e: io::Error) -> Self {
        Self {
            exit: 8,
            code: "output.io",
            message: e.to_string(),
        }
    }
}
impl From<serde_json::Error> for Problem {
    fn from(e: serde_json::Error) -> Self {
        Self {
            exit: 8,
            code: "output.json",
            message: e.to_string(),
        }
    }
}
impl From<prism::schema::Error> for Problem {
    fn from(e: prism::schema::Error) -> Self {
        Self {
            exit: 7,
            code: "schema.load",
            message: e.to_string(),
        }
    }
}
impl From<Fault> for Problem {
    fn from(e: Fault) -> Self {
        Self {
            exit: e.kind as u8,
            code: e.code,
            message: e.to_string(),
        }
    }
}
fn checked_file(path: &std::path::Path, reader: &Reader, opts: &Options) -> Report {
    let src = match FileSource::open(path) {
        Ok(src) => src,
        Err(e) => return Report::failure(0, None, e),
    };
    if !opts.progress {
        return reader.analyze(&src, opts.limits());
    }
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;
    let progress = prism::Progress::default();
    let show = |stage: &str, bytes: u64, fields: usize, steps: u64| {
        let source = path.to_string_lossy();
        if opts.output == Output::Text {
            let label = match stage {
                "inspect" => opts.lang.t("Inspecting", "正在检查"),
                "done" => opts.lang.t("Finished", "检查结束"),
                _ => opts.lang.t("Progress", "进度"),
            };
            let _ = writeln!(
                io::stderr().lock(),
                "{label}  {}  ·  {bytes} B  ·  {fields} {}  ·  {steps} {}",
                printable(&source),
                opts.lang.t("fields", "个字段"),
                opts.lang.t("steps", "步")
            );
        } else {
            let _ = writeln!(
                io::stderr().lock(),
                "{}",
                json!({
                    "version":REPORT_VERSION, "type":"progress", "source":source,
                    "data":{"stage":stage, "read":bytes, "fields":fields, "steps":steps}
                })
            );
        }
    };
    show("inspect", 0, 0, 0);
    let report = std::thread::scope(|scope| {
        let (finish, wait) = mpsc::channel::<()>();
        let progress = &progress;
        // A failed monitor thread is harmless. Initial and final counts are
        // emitted on the caller thread even if the host cannot spawn a worker.
        let _monitor = std::thread::Builder::new()
            .name("prism-progress".into())
            .spawn_scoped(scope, move || {
                while matches!(
                    wait.recv_timeout(Duration::from_millis(250)),
                    Err(RecvTimeoutError::Timeout)
                ) {
                    show(
                        "running",
                        progress.read(),
                        progress.fields() as usize,
                        progress.steps(),
                    );
                }
            });
        let r = reader.analyze(&progress.source(&src), opts.limits());
        drop(finish);
        r
    });
    let usage = &report.data.usage;
    show("done", usage.read, usage.field_count, usage.steps);
    report
}
fn batch(
    opts: &Options,
    out: &mut dyn Write,
    reader: &Reader,
    files: &[PathBuf],
    validate: bool,
) -> Result<u8, Problem> {
    let array = opts.output == Output::Json && files.len() > 1;
    let mut exit = 0;
    if array {
        write!(out, "[")?
    }
    for (i, file) in files.iter().enumerate() {
        if i > 0 && array {
            write!(out, ",")?
        }
        let report = checked_file(file, reader, opts);
        let view = if validate {
            Projection::Validation
        } else {
            Projection::Full
        };
        let code = display::output(opts, out, &file.to_string_lossy(), &report, view, false)?;
        exit = exit.max(code)
    }
    if array {
        writeln!(out, "]")?
    }
    Ok(exit)
}
fn selected<'a>(cmd: &Command, data: &'a Inspection) -> Vec<&'a prism::Node> {
    match cmd {
        Command::Get { path, .. } => data.get(path),
        Command::Locate { offset, bit, .. } => data.locate(*offset, *bit),
        Command::Search { query, .. } => data.search(query).collect(),
        _ => vec![],
    }
}
fn execute(cli: &Cli, out: &mut dyn Write) -> Result<u8, Problem> {
    let opts = &cli.opts;
    let lang = opts.lang;
    let text = opts.output == Output::Text;
    let limits = opts.limits();
    if !opts.param.is_empty() && matches!(&cli.command, Command::Schema { .. } | Command::Formats) {
        return Err(Problem::usage(lang.t(
            "--param requires an input to inspect",
            "--param 需要指定待解析的数据",
        )));
    }
    if let Command::Schema { file } = &cli.command {
        let s = opts.load(file)?;
        let m = s.manifest();
        if text {
            writeln!(
                out,
                "{} ({})  ·  {} {}",
                m.entry,
                m.dialect,
                m.modules.len(),
                lang.t("modules", "个模块")
            )?;
            for item in &m.modules {
                writeln!(out, "  {}  {}", item.id, item.sha256)?
            }
            writeln!(
                out,
                "exact       {}\nnormalized  {}\ncompatible  {}",
                m.exact, m.normalized, m.compatible
            )?;
            for rule in &m.rules {
                writeln!(
                    out,
                    "  {}  {}:{}",
                    printable(&rule.name),
                    printable(&rule.source),
                    rule.line
                )?
            }
        } else {
            writeln!(
                out,
                "{}",
                json!({"version":REPORT_VERSION,"type":"schema","data":m})
            )?
        }
        return Ok(0);
    }
    let mut reader = opts.reader()?;
    match &cli.command {
        Command::Inspect { files } => batch(opts, out, &reader, files, false),
        Command::Validate { files } => {
            if let Reader::Schema(schema) = &mut reader {
                schema.set_expansion(prism::schema::Expansion::All);
            }
            batch(opts, out, &reader, files, true)
        }
        Command::Hex { bytes } => {
            let buf = args::hex(bytes)?;
            let report = reader.analyze(&Memory(&buf), limits);
            Ok(display::output(
                opts,
                out,
                "<hex>",
                &report,
                Projection::Full,
                false,
            )?)
        }
        cmd @ (Command::Get { file, .. }
        | Command::Locate { file, .. }
        | Command::Search { file, .. }) => {
            if let Command::Get { path, .. } = cmd {
                reader.expand(path);
            }
            let mut report = checked_file(file, &reader, opts);
            if report.exit_code == 0 && selected(cmd, &report.data).is_empty() {
                report.exit_code = 3;
                report.data.status = "not_found";
                report.data.usage.error_count += 1;
                report.diagnostics.push(Diagnostic::fatal(Fault::invalid(
                    "query.missing",
                    0,
                    "no matching field",
                )));
            }
            let result = selected(cmd, &report.data);
            Ok(display::output(
                opts,
                out,
                &file.to_string_lossy(),
                &report,
                Projection::Selected(result),
                matches!(cmd, Command::Get { .. }),
            )?)
        }
        Command::Formats => {
            let catalog = prism::formats::EMBEDDED;
            let entries=catalog.iter().map(|p|json!({
                "id":p.id,"aliases":p.aliases().collect::<Vec<_>>(),"number":p.number,
                "dialect":"prism","storage":"embedded","description":p.description,
                "revision":p.version,"exact":p.exact,
                "ksy":p.ksy.map(|_|format!("@ksy/{}",p.id)),
                "auto":p.capabilities().probe,"read":true,"validate":p.capabilities().validate,
                "no_alloc":p.capabilities().allocation_free
            })).collect::<Vec<_>>();
            if text {
                writeln!(
                    out,
                    "{}  ·  {}",
                    lang.t("Embedded Prism DSL", "内嵌 Prism DSL"),
                    lang.t("read-only, no heap", "只读，无堆")
                )?;
                for p in catalog {
                    writeln!(
                        out,
                        "  {:16} {:16} {:21} {}",
                        p.id,
                        p.description,
                        if !p.capabilities().probe {
                            lang.t("manual", "手动")
                        } else {
                            lang.t("auto / manual", "自动或手动")
                        },
                        p.ksy.map(|_| format!("@ksy/{}", p.id)).unwrap_or_default()
                    )?
                }
            } else {
                writeln!(
                    out,
                    "{}",
                    json!({"version":REPORT_VERSION,"type":"formats","data":entries,
                    "sources":["file","memory"],"schema":["prism","ksy"],"access":"read_only",
                    "limits":{"max_fields":limits.max_fields,"max_read":limits.max_read,"max_steps":limits.max_steps,
                    "max_depth":limits.max_depth,"max_text":limits.max_text,"max_decoded":limits.max_decoded,"max_diagnostics":limits.max_diagnostics}})
                )?
            }
            Ok(0)
        }
        Command::Detect { file } => {
            if !matches!(reader, Reader::Auto) {
                return Err(Problem::usage("detect uses the embedded catalog"));
            }
            let src = FileSource::open(file)?;
            let d = prism::Registry::embedded().probe(&src, limits)?;
            if text {
                display::candidates(out, &d, lang)?
            } else {
                writeln!(
                    out,
                    "{}",
                    json!({"version":REPORT_VERSION,"type":"detection","data":d,"selected":d.unique().ok()})
                )?
            }
            if let Err(e) = d.unique() {
                diagnostic(
                    opts,
                    &file.to_string_lossy(),
                    &Diagnostic::fatal(e),
                    Some(&d),
                );
                Ok(e.kind as u8)
            } else {
                Ok(0)
            }
        }
        Command::Diff {
            old,
            new,
            structured,
        } => {
            let a = FileSource::open(old)?;
            let b = FileSource::open(new)?;
            let ranges = prism::diff_bytes(&a, &b, limits)?;
            let docs = (*structured || !matches!(reader, Reader::Auto))
                .then(|| (reader.analyze(&a, limits), reader.analyze(&b, limits)));
            let mut exit = 0;
            let changes = if let Some((lhs, rhs)) = docs.as_ref() {
                for (file, r) in [(old, lhs), (new, rhs)] {
                    for d in &r.diagnostics {
                        diagnostic(opts, &file.to_string_lossy(), d, r.data.detection.as_ref())
                    }
                    exit = exit.max(r.exit_code);
                }
                // An unselected reader has no tree. Comparing it to a parsed
                // document would incorrectly mark every field as changed.
                if [lhs, rhs]
                    .iter()
                    .any(|r| r.data.status == "needs_selection")
                {
                    Vec::new()
                } else {
                    prism::diff_fields(&lhs.data, &rhs.data)
                }
            } else {
                Vec::new()
            };
            if text {
                writeln!(
                    out,
                    "{} B → {} B  ·  {} {}",
                    a.len(),
                    b.len(),
                    ranges.len(),
                    lang.t("changed ranges", "处字节差异")
                )?;
                for range in &ranges {
                    writeln!(out, "  [{}, {})", range.start, range.end)?
                }
                for c in &changes {
                    let value = |n: Option<&prism::Node>| {
                        n.map_or_else(|| "–".into(), |f| printable(&f.display_value()))
                    };
                    writeln!(
                        out,
                        "  {}  {} → {}",
                        printable(c.path),
                        value(c.before),
                        value(c.after)
                    )?
                }
            } else {
                #[derive(serde::Serialize)]
                struct Diff<'a> {
                    version: u32,
                    #[serde(rename = "type")]
                    kind: &'static str,
                    old_size: u64,
                    new_size: u64,
                    ranges: Vec<prism::ByteDiff>,
                    fields: Vec<prism::FieldDiff<'a>>,
                    exit_code: u8,
                }
                serde_json::to_writer(
                    &mut *out,
                    &Diff {
                        version: REPORT_VERSION,
                        kind: "diff",
                        old_size: a.len(),
                        new_size: b.len(),
                        ranges,
                        fields: changes,
                        exit_code: exit,
                    },
                )?;
                writeln!(out)?
            }
            Ok(exit)
        }
        #[cfg(feature = "tui")]
        Command::Tui { .. } => unreachable!(),
        Command::Schema { .. } => unreachable!(),
    }
}
fn launch(cli: &Cli) -> Result<u8, Problem> {
    #[cfg(feature = "tui")]
    if let Command::Tui { file } = &cli.command {
        if cli.opts.out.is_some() || cli.opts.output != Output::Text {
            return Err(Problem::usage(
                "use interactive export from inside the terminal UI",
            ));
        }
        return tui::run(file, cli.opts.reader()?, &cli.opts);
    }
    let stream: Box<dyn Write> = if let Some(file) = &cli.opts.out {
        Box::new(OpenOptions::new().write(true).create_new(true).open(file)?)
    } else {
        Box::new(io::stdout().lock())
    };
    let mut out = io::BufWriter::new(stream);
    let code = execute(cli, &mut out);
    out.flush()?;
    code
}
fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(error) => {
            if !error.use_stderr() {
                let _ = error.print();
                return ExitCode::SUCCESS;
            }
            let args = std::env::args_os()
                .map(|x| x.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            let machine = args.windows(2).any(|x| {
                matches!(x[0].as_str(), "-o" | "--output")
                    && matches!(x[1].as_str(), "json" | "ndjson")
            }) || args.iter().any(|s| {
                matches!(
                    s.as_str(),
                    "--output=json" | "--output=ndjson" | "-ojson" | "-ondjson"
                )
            });
            if machine {
                Problem::usage(&error.to_string()).report(Output::Json)
            } else {
                let _ = error.print();
            }
            return ExitCode::from(2);
        }
    };
    let code = match launch(&cli) {
        Ok(n) => n,
        Err(e) => {
            e.report(cli.opts.output);
            e.exit
        }
    };
    ExitCode::from(code)
}
