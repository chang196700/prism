# Prism 0.3.0 静态版验收记录

本次在本地复验静态、只读的文件和内存输入。命令见[使用手册](cli.md)，编译与测试环境见[开发指南](development.md)。上一版的迁移数据保留在 [0.2.0 记录](verification-0.2.0.md)，旧版自动选择规则不适用于 0.3。

## 格式选择

| 输入和操作 | 观察结果 |
| --- | --- |
| `prism inspect VC_redist.x64.exe` | 对原始 25,502,344 字节样本仅探测 4,096 字节。无候选、无 IPv4 字段、无校验和误报。文本 stdout 为空，stderr 含 `format.unknown` 和手动选择提示，退出 5。测试文件未收入仓库 |
| `prism inspect samples/ipv4-tcp.bin -f ipv4` | 能读取 IPv4 及其 TCP 载荷。去掉 `-f ipv4` 时没有候选。同样检查了独立 TCP、JSON、Modbus RTU |
| `prism get samples/universal.macho "slices[1].header.architecture"` | 唯一候选直接返回 `"arm64"`。`-f mach-o`、`-f macho`、`-f mach` 归一为相同 ID |
| 双候选测试清单 | 高、低置信度同时命中时，CLI 提示两条可用的 `--format` 选项，退出 5。唯一命中低置信度时直接解析。结构化比较中如有一侧尚未选择，保留字节差异并跳过字段比较 |
| TUI 初始界面 | 无命中或唯一命中均先显示完整清单。命中项前置，七个布局与四个 KSY 入口可选。未确认前无字段。验证了多候选排序、编号、别名、筛选、手动切换、原始浏览、取消和终端恢复。显式格式或描述直接打开 |

回归入口包括 [SDK](../crates/prism/tests/formats.rs)、[CLI](../crates/prism-cli/tests/cli.rs)、[TUI](../crates/prism-cli/src/tui/mod.rs)、[终端交互](../tools/test_terminal.py)和[临时清单](../tools/test_catalog.py)。临时清单连续两次使用不同的源码副本和同一构建缓存，均验证了导入文件变化、单文件分发、别名和选择行为。

## Mach-O

- [描述](../formats/mach-o.prism)和[专项测试](../crates/prism/tests/macho.rs)覆盖 32/64 位、两种端序、通用架构表独立端序、乱序与重叠切片、超 4 GiB 的稀疏输入、截断、错误计数、命令边界、字符串、零填充、符号预算及归档。使用 Java 类文件前缀回归共享签名的冲突。
- 用 [check_macho.py](../tools/check_macho.py) 逐项比对 Apple `lipo` 和 `otool`。去重后共 26 份输入，55 个架构映像、924 条加载命令、553 个节。比对头字段、切片物理范围、架构名、命令种类与长度、节地址、标志、重定位范围字段和文件数据位置。输入包括两个分发样例、i386、x86_64、arm64 目标文件、通用目标文件、动态库、bundle、FAT64 动态库、系统程序与 Prism 自身。
- 用本机工具创建的双架构静态库保留两个 `archive` 区间，严格校验按设计报告不完整并返回 5。符号预览、归档和链接信息边界见 [Mach-O 手册](mach-o.md)。

## 构建与回归

| 目标 | 本地复验 |
| --- | --- |
| macOS Apple Silicon | 工作区全特性 72 个测试通过。CLI 关闭 TUI 后 9 个测试通过。仅 `macho` 特性 11 个专项测试通过。C 直接与宿主示例、10 组 PTY 场景通过 |
| macOS 通用二进制 | 使用 `lipo` 合并 arm64 和 x86_64，临时签名后通过 `codesign --verify --strict`。在 Apple Silicon 上原生与 Rosetta 两种方式执行查询。未做 Developer ID 签名或公证 |
| Linux arm64、x86_64 | 两个 musl 目标各通过 72 个工作区测试、样例读取与 C 示例。在本机容器运行，x86_64 经过转译 |
| Windows x86_64 | MSVC 目标完成编译检查。GNU 目标构建了 CLI、TUI 及 C 示例。在隔离的 Wine 环境中运行 CLI 和 C 示例，未在原生 Windows 或 Windows 终端上复验 |
| 无堆与其他目标 | 六组数据逐一链接无堆 C 静态库，在 QEMU Cortex-M4 上运行 Rust 读取、截断及限额样例。未在实体开发板上测量资源。`wasm32-wasip1` 通过描述目录编译检查 |
| 兼容性与质量 | Rust 1.88 最低版本检查、格式、Clippy、文档、依赖声明与 KSY 原文摘要通过。对照 Kaitai Struct 0.11.0 的 28 个输入，共 8,526 个字段和容器条目匹配。锁定的 1,107 项声明及分支中，执行 1,103 项，另 4 项由[不可达条件检查](schemas.md)验证 |

[模糊测试](../tools/fuzz-smoke.sh)覆盖格式探测与嵌入布局、描述编译、KSY 解释和损坏的布局指令。四个目标各运行 150,000 次，合计 600,000 次，无异常终止。

相关数字指本次测试集，不代表整个 Mach-O 或 KSY 语言的覆盖率。未触发远端 CI 或发布到外部服务。

## 分发与复验

当前目录中的 `dist/SHA256SUMS` 列出四份平台包与一份源码包。macOS 的两个架构切片、Linux 两个目标以及 Windows 程序均含相同的编译目录（29,885 字节）和 KSY 数据（274,189 字节）。在各可执行文件中逐一检查，均未发现整份 `.prism` 原文或测试用的 `samples.bin`。这些数字仅计数据大小，执行器、调用栈和报告另占空间。

`python3 tools/check_package.py --run macos-universal` 可在 macOS 核对归档清单、内容、摘要，并将可信的本机程序单独解出到空目录，检查七个入口、四份 KSY 及未知输入。另可将源码包解到新目录，根据[开发指南](development.md)从锁定依赖重建。离线重建需要事先准备 Rust 工具链、目标和依赖缓存。
