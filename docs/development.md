# 嵌入与开发指南

## 编译与裁剪

Rust 2024，最低 Rust 1.88，使用 Cargo 工作区和仓库锁文件。从根目录运行。默认构建的是带 TUI 的 CLI。

```sh
cargo build --locked --release
cargo build --locked --release -p prism-cli --no-default-features
cargo build --locked -p prism-formats --no-default-features --features png
cargo test --locked -p prism --no-default-features --features macho --test macho
cargo build --locked -p prism --no-default-features --features elf,json
cargo build --locked -p prism-capi --release
cargo doc --locked --workspace --all-features --no-deps
```

`prism-formats` 根据[清单](../formats/manifest.toml)和 Cargo 特性选择要嵌入的入口及共享规则。除 `mach-o` 对应 `macho`、`modbus-rtu` 对应 `modbus` 外，每种格式的裁剪特性都与其 ID 同名。兼容特性 `net` 同时启用 `ipv4` 和 `tcp`，单独启用 `pcap` 不会暴露其他独立入口。`all` 也会编入没有指定分组的条目。`prism` 和 `prism-capi` 转发这些 Cargo 特性。`prism/schema` 启用宿主描述解释和已选条目的 KSY 闭包，`prism-cli` 默认带 `tui`，关闭后保留全部命令行解析入口。Cargo 同一构建会合并特性，测量最小目标时请单独指定包。

`prism-schema`、`toml` 和 `serde` 在构建机上生成描述数据。用 `cargo tree --locked -p prism-formats --target thumbv7em-none-eabi --no-default-features --features modbus -e normal` 查看固件侧依赖。目标链接 `prism-core` 和 `prism-layout`，不链接源描述编译器、文件系统或分配器。目录包含模块名、原文摘要、闭包指纹和可执行布局。扩展方法见[新增格式](../formats/README.md)。

## Rust SDK

[inspect.rs](../crates/prism/examples/inspect.rs) 演示从内存打开会话，将一个逻辑窗口还原到 PNG 的两个原始片段。运行 `cargo run --locked -p prism --example inspect`。普通文件的典型读取流程如下。

```rust
use prism::{Limits, Reader, Session};

fn main() -> prism::Result<()> {
    let session = Session::open("samples/header64le.elf", Reader::Auto, Limits::default())?;
    let report = session.report();
    for d in &report.diagnostics {
        eprintln!("{} at {}  {}", d.code, d.offset, d.message);
    }
    if report.validation_exit() == 0 {
        for entry in session.get("header.entry") {
            println!("{}  {:?}", entry.display_value(), entry.spans);
        }
    }
    Ok(())
}
```

自 0.3 起，`Reader::Auto` 只考虑声明 `probe` 的描述，且只在唯一命中时解析。既有程序若读取网络报文、RTU、JSON，应改为 `Reader::Format("ipv4".into())` 等显式选择。交互入口使用 `Session::preview(source, limits)?`，从 `report().detection` 取候选，用 `prism::formats::EMBEDDED` 和可用的 KSY 描述补全列表，待用户选择后调用 `session.select(reader)?`。参见 [Mach-O](mach-o.md) 的字段和符号预算。

0.4 新增 `Reader::Configured`。使用穷尽匹配的 Rust 应用需要处理该分支。输入别名会解析为同一个规范格式 ID。无堆路径继续使用描述符上的 `with_parameters`。

```rust
let reader = prism::Reader::Configured {
    format: "pcapng".into(),
    parameters: vec![("block_limit".into(), 64), ("decode_dns".into(), 0)],
};
let session = prism::Session::open("samples/dns.pcapng", reader, prism::Limits::default())?;
assert_eq!(session.get("packet_count")[0].value, 1);
```

打开失败返回 `Fault`。打开成功后，解析失败、验证失败与部分结果都保存在报告中。`Report::exit_code` 表示检查状态，`Report::validation_exit()` 给出严格验证的退出码。`Session::locate`、`get` 和 `read_field` 都使用同一份报告。给 KSY 选择 `Reader::Schema(Box::new(prism::load_schema(path)?))`，加载错误类型为 `prism::schema::Error`。可用 `Session::expand` 展开路径，或在读取前调用 `with_expansion(Expansion::All)`。报告更新后应重新查询节点。

`prism::load_schema(path)` 同时接受普通路径和 `@ksy/elf` 等内嵌入口。`Schema::load` 是普通文件接口。`Schema::from_ksy_bundle` 接受逻辑路径和文本切片，不访问磁盘。内嵌目录可通过 `prism::formats::EMBEDDED` 遍历，`formats::find` 支持别名，`formats::by_number` 按 C v1 编号检索。`Registry::embedded()` 产生带发行描述的注册表，`Registry::builtins()` 保留为等价入口。

### 从 0.1 的专用 API 迁移

默认 CLI 的 `--format`、字段路径、诊断代码和 C v1 编号保留。Rust 侧请用 `formats::find(id)` 取代专用常量，`formats::EMBEDDED` 取代 `BUILTINS`。`Descriptor` 以 `with_parameters` 接收调用者提供的参数切片。切片只需在本次读取时有效。这个调用不会分配内存。

| 原调用 | 传给描述的参数 |
| --- | --- |
| `ElfSelection::All` | `elf` 使用默认参数 |
| `ElfSelection::Header` | `[("selection", 1)]` |
| `ElfSelection::Program(i)` | `[("selection", 2), ("index", i)]` |
| `ElfSelection::Section(i)` | `[("selection", 3), ("index", i)]` |
| `RtuRead::Request` 或 `Response` | `modbus-rtu` 传 `[("direction", 1)]` 或 `[("direction", 2)]` |
| `RtuRead::ReplyTo { unit_id: 1, quantity: 2 }` | `[("direction", 3), ("request_unit", 1), ("request_count", 2)]` |

```rust
use prism::{Limits, Memory, formats, run};

fn header(bytes: &[u8]) -> prism::Report {
    let params = [("selection", 1)];
    let reader = formats::find("elf").expect("enable elf").with_parameters(&params);
    run(&Memory(bytes), &reader, Limits::default())
}
```

ELF 行号从零开始。读取选择行时仍检查表总体范围及扩展计数，跳过行时报告 `incomplete`。Modbus RTU 的显式方向用于功能 03，自动模式缺少前序请求，不能可靠区分 8 字节请求与部分损坏响应。

实现事件接收器时，`Name::Quoted` 取代 `Name::Json`，`Value::QuotedString` 和 `Value::NumberToken` 取代 `JsonString` 和 `JsonNumber`。`Evidence<'_>`、关联名和校验名的文本按事件借用。宿主报告拥有诊断、候选依据、校验名和关联名的字符串。动态布局的 `Fault` 可通过 `Parser::diagnostic_text` 解析说明，`run` 与会话已代为处理。`run` 返回直接事件报告，若需要来源元数据与探测记录，使用 `inspect` 或 `Reader::analyze`。

### 自定义格式

[custom.rs](../crates/prism/examples/custom.rs) 加载 [record.prism](../samples/record.prism)，向空注册表注册描述，随后自动探测并读取数据。运行 `cargo run --locked -p prism --no-default-features --features schema --example custom`。`Parser` 是通用事件接口，发行格式只通过数据描述提供。`formats/` 中没有可执行的 Rust 扩展。`prism-layout` 的指令布局属于内部接口，持久化请保留源码和版本指纹。

### 无堆直接调用

外部嵌入式项目仅依赖 `prism-core` 与 `prism-formats`，关闭默认特性后选择一组。例如在相邻项目中使用以下 Cargo 配置，路径根据本地布局调整。

```toml
[dependencies]
prism-core = { path = "../prism/crates/prism-core" }
prism-formats = { path = "../prism/crates/prism-formats", default-features = false, features = ["modbus"] }
```

```rust
use prism_core::{Context, Event, Limits, Memory, Parser};

pub fn check(bytes: &[u8]) -> prism_core::Result<bool> {
    let source = Memory(bytes);
    let mut sink = |_: Event<'_>| Ok(());
    let mut ctx = Context::new(&source, &mut sink, Limits::default());
    let Some(reader) = prism_formats::find("modbus-rtu") else {
        return Ok(false);
    };
    reader.parse(&mut ctx)?;
    Ok(ctx.stats().errors == 0)
}
```

回调内可读取字段、位范围、检查和诊断。回调参数中的借用只在本次事件内有效。返回 `Ok` 表示完成读取，检查错误需要通过统计或事件判断。调用者还要为嵌套、CRC、输入和回调预留栈与工作区。[bare.rs](../crates/prism-formats/examples/bare.rs) 与 [mps2.ld](../tools/mps2.ld) 仅用于测试。示例借助模拟器半主机调用退出，移植到实板时需提供相应的启动、内存布局和终止处理。

## 稳定 C ABI v1

接口定义位于 [prism.h](../include/prism.h)。`prism_abi_version()` 返回 1，`prism_v1_formats()` 按 `1 << format` 指示已编入且有直接编号的描述。v1 的字段顺序、位标记和返回码保留，未来不兼容的变更要用新主版本的符号和结构体。调用方使用与目标平台 ABI 相匹配的指针与 `size_t` 宽度。

编号 7 保留给显式描述，8 对应 `PRISM_MACH_O`。0.4 追加 9 至 31，已有编号与函数签名不变。用 `prism_v1_formats() & (UINT32_C(1) << PRISM_UIMAGE)` 测试第 31 位。v1 的位图现已用满。今后可以继续注册没有 C 编号的入口，由 Rust 和前端按名称选择。增加 C 的名称选择能力应通过独立的新接口，不能重排位号或改变现有位图宽度。`PRISM_AUTO` 使用唯一签名匹配规则，原始报文与 JSON 需要手选。

- [direct.c](../examples/direct.c) 演示 `prism_v1_parse`。定义 `PRISM_DIRECT_ONLY` 可隐藏宿主接口。`limits=NULL` 使用默认值，回调可为 NULL。非零回调结果请求停止。调用方保留输入所有权，事件中所有借用在回调返回时到期。禁止异常、`longjmp` 或重入破坏 Rust 栈。直接解析可执行内嵌布局并报告诊断，缺上下文时要检查警告。
- [session.c](../examples/session.c) 演示 `prism_v1_session_new`、选择描述、文件或内存输入、查询、定位、报告和释放。路径为 UTF-8 长度切片，无结尾 NUL。输入缓冲区复制到会话，文件保持只读打开。`prism_v1_session_schema` 的路径支持 `@ksy/ipv4` 等内嵌入口，也可指定外部文件。其 `expand_all=1` 可使校验覆盖可达实例。`session_validate` 读取当前报告的严格校验状态。
- 同一会话的调用应串行。输出切片由库拥有，在下一次非常量调用或释放后失效，需保留时先复制。成功导出部分报告可返回 0，检查报告的 `exit_code` 和诊断。会话恰好释放一次。FFI 无法验证任意外部地址是否可读或可写，调用方必须保证地址、对齐、长度和生命周期正确。

```sh
sh tools/check-c.sh
rustup target add thumbv7em-none-eabi
sh tools/check-bare.sh
```

第一个脚本在 macOS 和 Linux 上用系统 C 编译器验证直接静态库与宿主动态库。第二个脚本逐个链接 30 个独立入口和兼容组合 `net`，分别验证每组无堆 C 静态库的构建。安装了 `qemu-system-arm` 和 Python 3 时，还会在模拟 Cortex-M4 上执行每组样例。裸机只需静态库。构建单个格式时可用下例，替换 `modbus` 即可。

```sh
cargo rustc --locked -p prism-capi --lib --crate-type staticlib --target thumbv7em-none-eabi --profile embedded --no-default-features --features modbus
```

每次构建会更新 `target/thumbv7em-none-eabi/embedded/libprism_capi.a`。裸机 C 调用者需提供平台的终止和基础内存例程。默认发布配置不会自动安装系统库。

独立 C 构建使用 `--profile embedded --no-default-features` 和所需的格式特性。它拥有自己的 panic 处理器。Linux 预编译核心库可能保留[异常处理符号引用](https://github.com/rust-lang/rust/issues/106864)，此配置在 Linux 将该入口与 panic 一样处理为终止进程。需要 Rust 标准库的应用使用 `host` 或直接依赖 Rust SDK。静态链接宿主库时应按目标工具链提供对应的系统库，例如这次用 Zig 链接 Linux musl 宿主示例时需要 `-lunwind`。可通过 `cargo rustc --locked -p prism-capi --release -- --print native-static-libs` 检查本机所需的库。

## 维护与复验

```sh
cargo fmt --all -- --check
rustfmt --edition 2024 --check fuzz/fuzz_targets/*.rs
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo test --locked -p prism-cli --no-default-features
cargo test --locked -p prism --no-default-features --features schema --test coverage -- --nocapture
cargo bench --locked -p prism --bench inspection
cargo build --locked -p prism-cli
python3 tools/test_terminal.py target/debug/prism
python3 tools/test_catalog.py
python3 tools/dependencies.py --check
```

- `python3 tools/check_formats.py target/debug/prism` 使用 Python 标准库交叉核对 ZIP、GZIP、TAR 和 WAVE。可在独立环境中运行 `uv run --no-project --with pillow --with pefile python tools/check_formats.py target/debug/prism --pillow --pe samples/header32.pe --pe samples/header64.pe`，生成图像变体并比对 PE 元数据。附加依赖只用于这一可选步骤。
- [清单预期](../fixtures/catalog.tsv) 独立列出样本、C 编号、是否自动识别和 KSY 模块数，供对照测试、单文件运行测试和打包校验使用。[跨格式回归](../crates/prism/tests/expanded.rs) 覆盖结构、定位、校验错误、字节序和预览限制。
- macOS 上运行 `python3 tools/check_macho.py target/debug/prism`，将样本和 Prism 程序的单架构及通用格式头、命令、节与物理位置同 `lipo` 和 `otool` 比较。命令后追加文件名可替换默认输入。另见 [Mach-O 测试](../crates/prism/tests/macho.rs)。
- [CI 配置](../.github/workflows/ci.yml) 覆盖 Linux、macOS、Windows 宿主构建及独立发行包测试，另有最低 Rust 版本、裸机链接、格式、静态分析与模糊测试。终端和 C 脚本在 Unix 环境运行。`rustfmt` 额外命令检查由宏声明的模块。
- `python3 tools/samples.py` 和 `uv run --with pyyaml python tools/ksy_vectors.py` 可重新构造受控样本。生成后检查差异，不能用重写预期值代替失败分析。
- 可选的 `sh tools/check-reference.sh` 使用 Node、npm、Python 3.9+ 和 uv，把 Kaitai 编译器 0.11.0 与 Python 运行库 0.11 装入 `target/reference-tools`。它只在开发机上对受信任的锁定描述和测试材料生成并运行参考代码。禁止用它执行外部未审核描述。工具安装后可离线运行 `python3 tools/check_reference.py target/release/prism`。这些工具和生成物不参与 Prism 的运行或分发。
- 安装 Rust nightly 和 `cargo install --locked cargo-fuzz` 后运行 `sh tools/fuzz-smoke.sh 5000`。四个目标分别覆盖发行布局、描述编译、KSY 解释和损坏指令，使用各自的临时语料目录。保留最小失败输入并添加回归测试。基准报告多轮中位数，仅同机器、编译参数和数据集的结果可直接比较。详细结果见[验收记录](verification.md)。

## 打包

在项目根目录构建完成后，运行以下示例。用当前目标平台名称替换 `local`。同时打多个平台时重复传入 `--binary 平台 文件`。脚本不会编译或签名。

```sh
cargo build --locked --release -p prism-cli
python3 tools/package.py --source --binary local target/release/prism
python3 tools/check_package.py --run local
(cd dist && shasum -a 256 -c SHA256SUMS)
```

`--source` 只收录工作区、测试、文档、样例与原始描述。二进制包使用独立白名单，仅包含可执行文件、使用说明、少量数据样本、许可证与第三方声明。程序无需外置 `.prism`、`.ksy`、`.rules`、清单或运行时服务。源码与二进制可分别打包。Windows 的 `.exe` 使用 ZIP，其他使用 tar.gz。每次调用生成该次输出的摘要清单。源码包不包含 Cargo 第三方依赖源码，首次构建需联网或已填充的 Cargo 缓存。发布前还应按[依赖维护说明](dependencies.md)核对目标上的许可与分发方式。
