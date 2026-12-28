# Prism 0.2.0 静态版验收记录

本记录针对 2026-12-26 的本地交付。范围是进程内只读检查，输入为普通文件和内存。复验命令与依赖见[开发指南](development.md)，命令行为和退出码见[使用手册](cli.md)。本轮没有向外部仓库发布或运行远端 CI。

## 格式迁移

- 所有 6 个入口都由[清单](../formats/manifest.toml)中的 `layout` 定义。生产工程已移除五个按格式编写的 Rust 模块。测试对比内嵌布局与本地文件的字节码、模块指纹、探测、值、类型、范围、链接、校验、诊断和限额。[内嵌对照](../crates/prism/tests/embedded.rs)对每份基础样本遍历全部截断点及每个位置的单字节变异。
- 使用迁移前保留的 0.1 可执行文件与 0.2 通用版交叉比对。58 个种子经截断、字节改动和补充随机数据后得到 4278 个分组输入，每个输入各跑指定格式及自动选择，共 8556 份结果。剔除新增的描述来源、定义位置与资源统计，逐项比较字段、跨度、关系、候选、校验、诊断和报告状态，最终一致。旧程序仅用于本次交叉检查，未进入发行包。
- [替换目录测试](../tools/test_catalog.py)在隔离副本中仅保留一份新布局。修改导入模块中的字节序，重复构建后相同输入从 258 变为 513，指纹也随之变化。隐藏源码目录仍能通过探测与别名执行，移除的条目不能再被选择。
- [异常输入测试](../crates/prism/tests/layout.rs)覆盖缺失依赖、越界、算术溢出、非法程序、未初始化变量、带关键字的文本、循环和导入模块的错误位置、无进度循环、无限递归、参数冲突、长词法值和 96 层嵌套。带模块闭包的 KSY 入口对 27 份对应样本逐份对照磁盘与内嵌报告。第 28 份使用专门的 ICC 测试入口，留在源码包。

## 内嵌数据大小

本次完整构建中，六份布局的指令合计 15185 字节。加上名称、版本、别名、模块摘要等目录信息，`catalog.bin` 共 16551 字节。四份可选 KSY 入口共用的 10 份原文及路径在 `ksy.bin` 中占 274189 字节。逐个核对 macOS 的两个架构切片、两份 Linux 程序和 Windows 程序，均含有完全相同的两段数据。七份 `.prism` 源文件和 `samples.bin` 均未作为完整文本或数据块编入这些程序。内嵌数据仍可提取，不适合存放秘密。

用 `tools/check-bare.sh` 逐项构建时，`elf`、`png`、`net`、`modbus`、`json` 的单组目录分别为 3607、2683、4450、2797、2953 字节，均未包含 KSY。可在对应目标的 `embedded/build/prism-formats-*/out` 中检查这些文件。上述数值只计描述数据，固件还需要执行器、上下文、用户接收器和栈空间。单独生成的 `samples.bin` 仅供示例链接。

## 从样例验证一条完整路径

在本目录的上一级构建 `cargo build --locked --release`。使用解压后的二进制包可以直接将下列 `./target/release/prism` 换成 `./prism`，在 Windows 中用 `.\prism.exe`。

| 操作 | 观察点 |
| --- | --- |
| `./target/release/prism get samples/header64le.elf header.entry` | 返回 `4198400`，即 `0x401000` |
| `./target/release/prism get samples/split.png idat -o json` | 12 字节载荷对应两段原始区间 `[60,65)` 和 `[77,84)` |
| `./target/release/prism locate samples/ipv4-tcp.bin 0 --bit 5` | 返回 `ipv4.ihl`，位索引从最高位 0 起算 |
| `./target/release/prism validate samples/segment.tcp -f tcp` | 缺少伪首部所需的 IP 上下文，严格校验退出 5 |
| `./target/release/prism hex "01 03 00 00 00 0A C5 CC" -f modbus-rtu -o json` | CRC 已损坏，退出 3。stdout 是报告，stderr 含 `rtu.crc` |
| `./target/release/prism get samples/log.json tag` | 同名键的两个值按原始顺序保留 |
| `./target/release/prism schema @ksy/ipv4` | 离线列出含环形导入的 6 个模块和三类指纹 |
| `./target/release/prism tui samples/split.png --lang zh-CN` | 输入 `/idat` 并回车，按 `x` 切换两个区间，`?` 显示帮助，`q` 退出 |

## 平台和接口

| 环境 | 实际执行和通过的检查 |
| --- | --- |
| macOS ARM64，Rust 1.96 | 全工作区 56 项测试，关闭 TUI 后 8 项 CLI 集成测试，C 直接静态库和宿主动态库示例，5 组伪终端交互 |
| macOS Universal | 合并 ARM64 和 x86-64 切片，验证本地临时签名。ARM64 和系统转译下的 x86-64 均读出正确 ELF 入口，通用版复跑终端和 KSY 交叉验证 |
| Linux ARM64 与 x86-64，musl | 在本机 Linux 容器环境执行两组二进制。每组通过 56 项工作区测试、5 组伪终端交互、五格式校验、C 直接和宿主静态链接示例 |
| Windows x86-64 | MSVC 目标通过 `cargo check`。GNU 目标用 Rust 1.88 与 Zig 链接，CLI 与 C 程序通过 Wine 10 运行检查。未在原生 Windows 控制台操作 TUI |
| `thumbv7em-none-eabi` | 每组内嵌描述单独链接无分配器的程序，在 QEMU 11.1.3 的 MPS2 AN386 模拟 Cortex-M4 上执行正常、截断和字段限额样例。另为五组分别构建无堆 C 静态库。未测试实体板的栈、时钟或外设 |
| `wasm32-wasip1` | `prism-formats` 的完整布局目录通过目标编译检查，未交付浏览器 UI 或 WASM 二进制包 |
| 兼容性与维护 | Rust 1.88.0 全特性、全部目标类型检查，Rustfmt、Clippy 拒绝警告、Rustdoc 拒绝警告、锁文件和 143 个第三方包的清单比对均通过 |

macOS 包采用 ad hoc 签名，未作 Developer ID 签名或公证。Windows 可执行文件未作 Authenticode 签名。二进制包包含可执行文件、说明、示例数据和许可证，SDK 源码在单独的源码包中。C 链接库需按自己的目标、位宽和所需格式构建。跨架构转译或模拟的运行结果不用于推断原生平台性能。

## 交付物复验

`python3 tools/check_package.py` 验证归档摘要与内容白名单。四份平台包均无 `.prism`、`.ksy`、`.rules`、`.toml` 或 `.rs` 文件。指定 `--run macos-universal` 可以从可信的本机构建包中单独取出程序并在空目录执行 6 份布局和 4 份内嵌 KSY。Linux 两种架构及 Wine 10 中的 Windows 程序也在断网环境逐项通过了相同的测试。

在单独目录解出源码包，用已缓存的 Cargo 依赖离线构建并验证工作区测试、C 示例、终端和无堆检查。重新生成样例及 28 份 KSY 用例，逐文件比对一致。对平台包单独检查启动和样例读取，并核对 Windows 可执行文件与 Wine 测试文件的摘要。相同的二进制与源码重新打包，归档逐字节一致。此项仅验证打包过程，没有要求不同工具链产生相同的二进制。

下载包和同目录的 `SHA256SUMS` 后，可在 macOS 上运行 `shasum -a 256 -c SHA256SUMS`，Linux 上运行 `sha256sum -c SHA256SUMS`。只取一个包时，在清单中选取相应一行核对。摘要可发现传输损坏，不能验证发布者的身份。

## 覆盖范围

- [五组静态矩阵](../crates/prism/tests/formats.rs)逐个切点比较两片内存和连续内存的字段、校验、关联及诊断。对固定样例的所有非完整前缀、损坏字节、字段、读取和步骤超限分别断言结果。另查 ELF 大小端、位宽和扩展计数，PNG 块顺序与 IDAT 拼接，IPv4/TCP 校验和，Modbus 方向、数量与原始请求关联，JSON 重名和 Unicode。属性测试覆盖任意字节和字符串。
- [宿主测试](../crates/prism/tests/host.rs)覆盖缓存页边界、输入长度变化、取消、部分结果、跨块差异、导入变化与诊断位置。合成的 4 TiB 随机访问源只需读取探测前缀和最小 ELF 头。该测试关注读取上界，未测量 4 TiB 实盘吞吐。等长并发改写可能无法检测，检查期间应保持输入稳定。
- [CLI 集成](../crates/prism-cli/tests/cli.rs)检查通道分离、退出码、批处理、不可覆盖导出和显式描述。涉及文件和终端的行为另用[伪终端脚本](../tools/test_terminal.py)验证搜索、分段、位跳转、语言、描述切换、规则、导出和终端恢复。
- [描述回归](../crates/prism/tests/schema.rs)覆盖两种语言、惰性展开、字节终止符、解压位置、规则绑定、短路定位与解释器限额。已核对[四个 KSY 入口及其递归依赖](../formats/ksy/README.md)共 10 份原始描述的校验值。
- 禁用全部内嵌条目时，[兼容测试](../crates/prism/tests/coverage.rs)用 28 个输入核对 222 项字段断言。1107 个声明和分支结果中实际命中 1103 个。剩余 4 个要求非负的 ELF 流位置小于 0，测试逐项核对静态条件。详见[逐项见证](../fixtures/ksy/witnesses.tsv)。这组结论限于锁定的读取描述。
- [独立对照](../tools/check_reference.py)使用官方编译器 0.11.0 和 Python 运行库 0.11，展开同一语料的实例。8526 个字段与容器条目匹配，含枚举、引用、原始和解码字节。覆盖统计不等同于所有格式组合的正确性证明。
- 本次以官方 ELF KSY 展开两个 Linux 可执行文件。ARM64 版触及默认 100000 字段上限时返回 6，报告为 `limited` 和 `incomplete`，诊断带输入和描述位置。改用 `--max-fields 400000 --max-text 67108864` 后，ARM64 和 x86-64 分别得到 197532 和 84561 个字段，均通过描述内检查。重新构建可能改变这些计数。

## 健壮性与性能

`sh tools/fuzz-smoke.sh 150000` 对[内嵌布局](../fuzz/fuzz_targets/embedded.rs)、[描述加载](../fuzz/fuzz_targets/descriptions.rs)、[KSY 解释](../fuzz/fuzz_targets/interpreted.rs)和[指令解码](../fuzz/fuzz_targets/program.rs)各完成 150000 次运行，未发现崩溃或超时。单个变异输入最大 8192 字节，单例超时 10 秒。`cargo audit` 对工作区锁文件的当次检查通过，数据库含 1691 项公告。上述检查不能排除未知问题。

[微基准](../crates/prism/benches/inspection.rs)在内存中测量，先预热并调节批次长度，再报告七轮中位数。索引查询预先建立索引。在本机 macOS ARM64 上连续运行五次该基准，下表取五次结果的中位数，不包含进程启动、磁盘和终端绘制。

| 数据 | 直接事件接收 | 生成报告 |
| --- | ---: | ---: |
| Modbus RTU，8 B | 0.94 µs | 1.56 µs |
| IPv4/TCP，43 B | 2.22 µs | 6.58 µs |
| PNG，100 B | 6.88 µs | 17.79 µs |
| ELF，2135 B | 20.49 µs | 82.46 µs |
| JSON，95 B | 8.45 µs | 9.17 µs |

5000 项 JSON 数组生成报告约 3.09 ms。运行之间有波动，五次结果为 2.82 至 3.68 ms。作为参考，0.1 记录的同机同样本 Modbus 直接读取约 0.11 µs、JSON 数组报告约 0.88 ms。本轮执行器逐指令检查预算和操作数，通用解释存在额外成本。两次测试的预热方法与运行环境存在差异，数值只用于识别后续需要测量的路径。