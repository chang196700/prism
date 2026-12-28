# 用 Prism 检查 Mach-O

`mach-o` 是内嵌格式，手动选择可写 `-f mach-o`、`-f macho` 或 `-f mach`。三种写法在报告中都使用 `mach-o`。描述、探测和校验均来自 `formats/mach-o.prism`。运行程序不依赖 Apple 工具、文件扩展名或本地描述文件。

## 从架构到文件偏移

以下示例使用分发包中的两个小型目标文件。文件路径和查询表达式分开传入，带方括号的路径要加引号。

```sh
prism detect samples/arm64.macho
prism get samples/arm64.macho header.architecture
prism get samples/arm64.macho "load_commands[0].sections[0].sectname"
prism validate samples/universal.macho
prism get samples/universal.macho fat_header.nfat_arch
prism get samples/universal.macho "slices[1].header.architecture"
prism get samples/universal.macho "slices[1].load_commands[0].sections[0].data" -o json
prism get samples/universal.macho "slices[1].load_commands[3].symbols[0].name"
prism locate samples/universal.macho 648
prism tui samples/universal.macho --lang zh-CN
```

`arm64.macho` 的第一个节名为 `__const`。`universal.macho` 里的两个切片依次是 `x86_64`、`arm64`。表中的 `architectures[1].offset` 是 384，节头的 `offset` 字段仍显示原始值 264。两者相加得到外层文件偏移 648。`data.spans` 指向文件中的 `[648,656)`。`symbols[0].name` 的值为 `_value`，点选名称定位到字符串表，点选 `n_strx` 定位到符号记录中的索引。

TUI 启动后请确认格式。可用 `/` 搜索 `sectname` 或 `symbols[0].name`，`n` 切换命中项，`g648` 后回车跳到示例字节。使用 `f` 重新选择格式。其他按键见[使用手册](cli.md)。

## 支持范围

| 对象 | 读取和验证 |
| --- | --- |
| 单架构文件 | 32 位和 64 位、两种端序。`header` 提供原始魔数值、字宽标志、端序标志、CPU 类型与子类型、架构名、文件类型、命令数量与总长、标志位等 |
| 通用二进制 | FAT32 和 FAT64 架构表，支持交换字节序。`fat_header`、`architectures[i]`、`slices[i]` 分别描述容器头、架构表记录和内容。检查表长度、偏移、大小、对齐、切片重叠和 CPU 一致性。每个切片独立判断字宽与端序 |
| 加载命令 | `load_commands[i]` 保留 `cmd`、`cmdsize` 和 `kind`。检查命令头、步长、对齐和总长度。未知命令保留 `payload`。支持 `LC_MAIN`、UUID、版本、构建工具、动态库、加载器、运行路径、线程状态、文件集条目等常用命令 |
| 段与节 | 虚拟地址、长度、文件偏移、保护属性、节名与数据区间、重定位表范围。区分文件内容与只在内存中补零的区域，后者不生成虚假的 `data` 字段 |
| 符号与链接信息 | 符号与字符串表、动态符号表、dyld 数据范围、链接编辑区载荷。检查整张表的存储边界以及已展开的符号名索引和终止符。表中的 `nsyms` 始终是原始数量 |

Mach-O 结构和命令对应 Apple 的 [loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)，通用架构表与 CPU 标识分别参照 [fat.h](https://github.com/apple-oss-distributions/cctools/blob/main/include/mach-o/fat.h) 和 [machine.h](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/machine.h)。`CA FE BA BE` 也可能是 [Java 类文件的开头](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html#jvms-4.1)。对该签名，探测器还要求首条架构记录、表和首个切片的范围合理，若前缀包含首个切片的标志则进一步核对。残缺的通用二进制可用 `-f mach-o` 请求诊断。

## 展开上限与边界

- 每个 `LC_SYMTAB` 默认预览前 32 项。`symbols_truncated` 表示还有未展开的符号，`symbols` 的范围仍覆盖整张表。未展开的符号名不会逐项验证。字符串预览超过 256 字节或无法解释为 UTF-8 时保留字节范围。
- Rust 调用者可用 `descriptor.with_parameters(&[("symbol_limit", 128)])` 调整预览数量，设为 0 可以只保留表范围。默认 CLI 和 TUI 使用描述中的上限。大数组仍受全局字段、读取与步数预算约束。
- 通用二进制中的 `ar` 归档切片以 `archive` 原始字节保留，发出 `macho.archive` 提示，严格校验返回 5。链接编辑载荷、线程寄存器及重定位记录没有逐条解码。代码签名只报告命令及存储区域。结构校验不验证签名信任关系，也不反汇编或执行输入。
