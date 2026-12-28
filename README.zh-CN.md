# Prism · 棱镜

[English](README.md) · [使用手册](docs/cli.md) · [编写描述](docs/layout.md) · [Rust 与 C](docs/development.md) · [架构](docs/architecture.md)

Prism 0.4 支持在 Linux、macOS、Windows 上检查普通文件和内存数据，查询结构、校验字段、比较差异，并在字段与原始字节之间双向定位。CLI 和 TUI 共用进程内 Rust SDK。

**只复制可执行文件即可运行。** [格式清单](formats/manifest.toml)管理 30 个入口。探测条件、字段、校验和关联都写在 [Prism DSL](formats/) 中，构建时编译为只读数据。所有入口使用同一个无堆执行器。完整程序还包含四份官方 KSY 入口和递归依赖，离线使用无需另外安装描述文件或编译器。

## 快速使用

[下载最新版本](https://github.com/chang196700/prism/releases/latest) · [校验下载文件](docs/releases.md) · [GitHub Actions](https://github.com/chang196700/prism/actions/workflows/release.yml)

解压二进制包后可直接运行 `./prism` 或 `.\prism.exe`。从源码构建需要 Rust 1.88 或更高版本。

```sh
cargo build --locked --release
./target/release/prism formats
./target/release/prism hex "01 03 00 00 00 0A C5 CD" -f modbus-rtu
./target/release/prism get samples/header64le.elf header.entry
./target/release/prism get samples/universal.macho 'slices[1].header.architecture'
./target/release/prism inspect samples/header64.pe
./target/release/prism get samples/dns.pcapng 'blocks[2].dns.answers[0].name'
./target/release/prism inspect samples/ipv4-tcp.bin -f ipv4 -o json
./target/release/prism tui samples/split.png --lang zh-CN
```

三条查询分别返回 `4198400`、`"arm64"` 和 `"example.org"`。TUI 默认先列出格式，即使只有一个候选也会等你确认。按 `Enter` 打开所选格式，按 `Esc` 直接查看原始字节。在浏览界面用 `Tab` 切换字段与字节，`?` 查看帮助，`i` 切换中英文，`q` 退出。默认语言为英文。可用 `cargo install --locked --path crates/prism-cli` 安装到本机。

## 选择格式

| 内嵌描述 | 读取与校验范围 |
| --- | --- |
| [elf](formats/elf.prism) | ELF32/64、大小端、表范围、扩展计数、程序头、节头与名称 |
| [mach-o](formats/mach-o.prism) | [32/64 位、大小端、通用二进制](docs/mach-o.md)、架构切片、加载命令、段、节与符号预览 |
| [png](formats/png.prism) | IHDR、块顺序、CRC-32、分段 IDAT 来源 |
| `pe`、`wasm` | PE32/PE32+ 节、导入导出，WebAssembly 节、函数签名、名称和字节范围 |
| `zip`、`gzip`、`tar` | ZIP64 和本地记录、gzip 头尾、TAR 路径及校验和，仅读取归档结构 |
| `jpeg`、`bmp`、`gif`、`webp`、`wav` | 图像尺寸、表、帧和块边界、采样率与 PCM 对齐 |
| `pcap`、`pcapng` | 离线抓包、接口、时间戳、逐层解析和报文诊断 |
| `ethernet`、`arp`、`ipv4`、`ipv6`、`tcp`、`udp`、`icmp`、`icmpv6`、`dns` | VLAN、扩展头、有上下文的校验和、DNS 域名和压缩引用 |
| `modbus-rtu`、`modbus-tcp` | 单个 RTU 帧或 MBAP 消息，功能字段、长度、请求上下文与 RTU CRC-16 |
| `uf2`、`dtb`、`uimage` | 固件块、设备树节点和属性、U-Boot 旧版镜像与 CRC |
| `json` | 语法、UTF-8、转义与代理对、重复键、数字原文 |

[格式指南](docs/formats.md)列出了样本、查询路径、预览参数与校验范围。只有 18 个具备明确签名的入口参与探测。裸网络报文、两种 Modbus 及 JSON 需要 `-f ID`。显式指定格式后可传数值参数，例如 `prism inspect samples/dns.pcap -f pcap --param decode_packets=0`。

CLI 命中一个候选直接解析，命中多个时列出可用的 `--format ID`，没有命中时提示指定格式或描述。后两种情况都返回退出码 5。TUI 将命中项排在最前面，同时列出所有其他选项。可按名称筛选或用翻页键浏览。指定 `-f ID` 或 `--schema` 可跳过列表。

`--schema @ksy/elf`、`@ksy/png`、`@ksy/ipv4`、`@ksy/tcp` 使用[官方 KSY 的字段和校验](formats/ksy/README.md)。也可以显式加载自己的 `.prism` 或 `.ksy` 文件，同名文件不会自动覆盖内嵌描述。

```sh
./target/release/prism schema @ksy/ipv4
./target/release/prism get samples/header64le.elf header.entry_point --schema @ksy/elf
./target/release/prism hex "50 52 00 02 41 42" --schema samples/record.prism
./target/release/prism validate samples/frame.bin --schema samples/frame.ksy --rules samples/frame.rules
```

`inspect` 保留部分结果。严格校验使用 `validate`。JSON 与 NDJSON 带版本号，诊断和进度写入标准错误。大文件按页读取，请在检查期间保持输入不变。当前版本只读，暂缓 GUI、IPC、实时采集、标准输入数据源、编辑重建和持续输出。

## 裁剪与复验

```sh
cargo build --locked -p prism-cli --no-default-features
cargo build --locked -p prism-formats --no-default-features --features modbus
cargo run --locked -p prism --no-default-features --features schema --example custom
cargo test --locked --workspace --all-features
python3 tools/test_catalog.py
python3 tools/check_formats.py target/release/prism
```

[增加格式](formats/README.md) · [KSY 兼容范围](docs/schemas.md) · [架构决策](docs/adr/README.md) · [验收记录](docs/verification.md) · [第三方依赖](docs/dependencies.md)

项目代码采用 [MIT](LICENSE)，上游 KSY 文件保留各自的 CC0 声明。
