use crate::Problem;
use clap::{Args, Parser, Subcommand, ValueEnum};
use prism::{
    Limits, Reader,
    schema::{Expansion, Schema},
};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    Text,
    Json,
    Ndjson,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Lang {
    #[value(name = "en")]
    En,
    #[value(name = "zh-CN", alias = "zh", alias = "zh-cn")]
    Zh,
}
impl Lang {
    pub fn t<'a>(self, en: &'a str, zh: &'a str) -> &'a str {
        if self == Self::Zh { zh } else { en }
    }
}
#[derive(Parser, Debug)]
#[command(
    name = "prism",
    version,
    about = "Inspect static files and byte buffers • 静态数据检查工具",
    after_help = "Examples / 示例\n  prism inspect samples/split.png --output json\n  prism get samples/header64le.elf header.entry\n  prism hex '01 03 00 00 00 0A C5 CD' --format modbus-rtu\n  prism inspect samples/split.png --schema @ksy/png\n  prism tui samples/log.json"
)]
pub struct Cli {
    #[command(flatten)]
    pub opts: Options,
    #[command(subcommand)]
    pub command: Command,
}
#[derive(Args, Debug)]
pub struct Options {
    /// Select a format explicitly. See "prism formats" / 手动指定格式，列表见 prism formats
    #[arg(short = 'f', long, global = true, conflicts_with = "schema")]
    pub format: Option<String>,
    /// Set an embedded layout parameter (repeatable) / 指定内嵌描述参数，可重复
    #[arg(long, global = true, value_name = "NAME=UINT", value_parser = parameter)]
    pub param: Vec<(String, u64)>,
    /// Read a .prism, .ksy or @ksy/ID / 加载本地或内嵌描述
    #[arg(long, global = true)]
    pub schema: Option<PathBuf>,
    /// Directory containing all KSY imports / 导入根目录
    #[arg(long, global = true)]
    pub schema_root: Option<PathBuf>,
    /// Attach a read-only rule file / 外置校验规则
    #[arg(long, global = true)]
    pub rules: Option<PathBuf>,
    /// Evaluate all reachable schema instances / 展开惰性字段
    #[arg(long, global = true)]
    pub expand: bool,
    /// Report encoding / 输出格式
    #[arg(short = 'o', long, global = true, value_enum, default_value = "text")]
    pub output: Output,
    /// Write to a new file, never overwrite / 导出到新文件
    #[arg(long, global = true, value_name = "NEW_FILE")]
    pub out: Option<PathBuf>,
    /// Human interface language / 界面语言
    #[arg(long, global = true, value_enum, default_value = "en")]
    pub lang: Lang,
    /// Show per-input progress on stderr / 在标准错误显示进度
    #[arg(long, global = true)]
    pub progress: bool,
    #[arg(long, global = true)]
    pub max_fields: Option<u32>,
    #[arg(long, global = true)]
    pub max_read: Option<u64>,
    #[arg(long, global = true)]
    pub max_steps: Option<u64>,
    #[arg(long, global = true)]
    pub max_depth: Option<u16>,
    #[arg(long, global = true)]
    pub max_diagnostics: Option<u32>,
    #[arg(long, global = true)]
    pub max_text: Option<usize>,
    #[arg(long, global = true)]
    pub max_decoded: Option<usize>,
}
impl Options {
    pub fn limits(&self) -> Limits {
        let d = Limits::default();
        Limits {
            max_fields: self.max_fields.unwrap_or(d.max_fields),
            max_depth: self.max_depth.unwrap_or(d.max_depth),
            max_read: self.max_read.unwrap_or(d.max_read),
            max_steps: self.max_steps.unwrap_or(d.max_steps),
            max_text: self.max_text.unwrap_or(d.max_text),
            max_decoded: self.max_decoded.unwrap_or(d.max_decoded),
            max_diagnostics: self.max_diagnostics.unwrap_or(d.max_diagnostics),
        }
    }
    pub fn load(&self, path: &std::path::Path) -> Result<Schema, Problem> {
        let mut s = if let Some(root) = &self.schema_root {
            if path.to_str().is_some_and(|s| s.starts_with("@ksy/")) {
                return Err(Problem::usage("embedded schemas have a fixed import root"));
            }
            Schema::load_in(path, root)
        } else {
            prism::load_schema(path)
        }?;
        if let Some(rules) = &self.rules {
            s = s.with_rules(rules)?;
        }
        if self.expand {
            s.set_expansion(Expansion::All)
        }
        Ok(s)
    }
    pub fn format_reader(&self, id: String) -> Reader {
        // A new selection in the TUI must never inherit a different layout's settings.
        if !self.param.is_empty()
            && let Some(original) = self.format.as_deref()
            && (original == id || prism::formats::find(original).is_some_and(|d| d.id == id))
        {
            Reader::Configured {
                format: id,
                parameters: self.param.clone(),
            }
        } else {
            Reader::Format(id)
        }
    }
    pub fn reader(&self) -> Result<Reader, Problem> {
        if !self.param.is_empty() && self.format.is_none() {
            return Err(Problem::usage(self.lang.t(
                "use --param with an explicit --format",
                "使用 --param 时请用 --format 指定格式",
            )));
        }
        if let Some(path) = &self.schema {
            return Ok(Reader::Schema(Box::new(self.load(path)?)));
        }
        if self.schema_root.is_some() || self.rules.is_some() || self.expand {
            return Err(Problem::usage(self.lang.t(
                "use --schema with schema options",
                "请同时使用 --schema 指定描述文件",
            )));
        }
        Ok(self
            .format
            .clone()
            .map_or(Reader::Auto, |id| self.format_reader(id)))
    }
}
fn parameter(s: &str) -> Result<(String, u64), &'static str> {
    const ERR: &str = "expected NAME=UINT (decimal or 0x hex) / 请输入 名称=无符号整数";
    let (name, v) = s.split_once('=').ok_or(ERR)?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(ERR);
    }
    let value = if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        v.parse::<u64>()
    }
    .map_err(|_| ERR)?;
    Ok((name.to_owned(), value))
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Inspect one or more regular files / 检查一个或多个普通文件
    Inspect {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Inspect an in-memory hex literal / 检查十六进制字节
    Hex { bytes: String },
    /// Retrieve every occurrence of a field path / 按路径查询字段
    Get { file: PathBuf, path: String },
    /// Find fields by name or text / 搜索字段
    Search { file: PathBuf, query: String },
    /// Find fields at a byte offset and optional MSB-first bit / 按字节或位反查
    Locate {
        file: PathBuf,
        #[arg(value_parser=address)]
        offset: u64,
        #[arg(long,value_parser=clap::value_parser!(u8).range(0..=7))]
        bit: Option<u8>,
    },
    /// Require complete validation / 严格校验
    Validate {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// List matches for declared signatures / 列出有签名且命中的格式
    Detect { file: PathBuf },
    /// Compare raw positions and optionally parsed fields / 比较字节及结构化字段
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long)]
        structured: bool,
    },
    /// List embedded descriptions / 列出内嵌描述
    Formats,
    /// Check a schema and print dependencies and fingerprints / 检查描述与依赖
    Schema { file: PathBuf },
    #[cfg(feature = "tui")]
    /// Choose a format and browse fields and bytes / 选择格式并浏览字段和字节
    Tui { file: PathBuf },
}
pub fn address(s: &str) -> Result<u64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse()
    }
    .map_err(|_| "expected decimal or 0x-prefixed offset".into())
}
pub fn hex(s: &str) -> Result<Vec<u8>, Problem> {
    let mut out = Vec::new();
    for token in s
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ':' | '_'))
        .filter(|s| !s.is_empty())
    {
        let digits = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if digits.is_empty()
            || digits.len() % 2 != 0
            || !digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Problem::usage(
                "invalid hexadecimal byte pair / 无效的十六进制字节",
            ));
        }
        for i in (0..digits.len()).step_by(2) {
            out.push(u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        }
    }
    if out.is_empty() {
        return Err(Problem::usage("no bytes supplied / 缺少字节"));
    }
    Ok(out)
}
