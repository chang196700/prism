# 使用 Prism

本文的 `prism` 指安装后的命令。源码目录可以换成 `cargo run --locked --` 或构建后的 `./target/release/prism`。`prism --help` 和 `prism <命令> --help` 列出当前构建可用的选项。`--lang en` 为默认，`--lang zh-CN` 切换简体中文界面。协议字段、标识符、机器状态和部分依赖库的底层消息保留英文。

## 只用一个程序

可将 `prism` 或 `prism.exe` 单独复制到其他目录运行。可执行文件内嵌布局及官方 KSY 所有导入。下面的命令不依赖本地描述或输入文件。

```sh
prism formats
prism hex "01 03 00 00 00 0A C5 CD" -f modbus-rtu
prism schema @ksy/ipv4 -o json
```

- `-f ID` 或 `--format ID` 选择默认 Prism 描述。见[30 个入口、样本和字段](formats.md)。`pe` 也可写成 `exe` 或 `dll`，`mach-o` 也可写成 `macho` 或 `mach`，`ipv4` 有别名 `ipv4-tcp`，`modbus-rtu` 有别名 `modbus`。
- `--param NAME=UINT` 配合 `-f` 向内嵌入口传值，例如 `prism inspect samples/dns.pcapng -f pcapng --param decode_packets=0`。同一命令可传不同名称，值支持十进制与 `0x`。未知或重复名称返回 7。TUI 从命令行接收相同参数，另选不同格式时不继承。
- `--schema @ksy/elf`、`@ksy/png`、`@ksy/ipv4` 或 `@ksy/tcp` 选择官方 KSY 语义。例如默认入口使用 `header.entry`，官方定义使用 `header.entry_point`。这类内嵌入口使用自身的导入目录，不能再指定 `--schema-root`。
- `--schema path.prism` 和 `--schema path.ksy` 显式加载本地描述。同名本地文件不会替换默认项。外部文件及规则须另行提供，源码包附有示例。`--rules` 适用于 `frame` 和 KSY，`layout` 直接声明检查与导入规则。
- `formats -o json` 返回版本、别名、描述指纹、探测能力和可用的内嵌 KSY 选择器。使用默认格式的报告含 `schema.storage = "embedded"`、入口、模块及其摘要。诊断给出原始字节位置和适用的描述行号。

## 自动探测与手动选择

`prism formats` 列出实际编入的格式。`prism detect FILE` 只探测，最多查看 4096 字节和输入总长度，输出候选、依据、置信度与预算。18 个签名入口参与探测，例如 PE 同时核对 MZ 和偏移处的 PE 签名，RIFF 继续区分 WAVE 与 WebP。裸网络报文、Modbus 和 JSON 均需手动选择。程序不会根据扩展名或长度猜测格式。

| 命中数 | CLI 解析命令 | TUI 默认启动 |
| --- | --- | --- |
| 0 | 提示用 `--format ID` 或 `--schema FILE`，退出 5 | 列出全部格式，另可按 `Esc` 查看原始字节 |
| 1 | 直接使用该格式 | 将命中项排在第一位，等用户确认 |
| 多个 | 列出各候选对应的 `--format ID`，退出 5 | 先列出所有命中项，再列其他格式 |

置信度仅影响候选顺序。`-f` 或 `--schema` 跳过探测和启动选择，仍执行读取与校验。解析命令在等待明确选择时不会从终端读入答案。文本提示写入标准错误，机器报告在 `detection.candidates` 保留候选。`detect -o json` 的列表位于 `data.candidates`。签名命中无法保证文件完整，已知格式的残缺输入可以手动打开。原始字节 `diff` 无需探测。

## 从字段到字节

```sh
prism formats -o json
prism detect samples/header64.pe
prism get samples/dns.pcapng 'blocks[2].dns.answers[0].name'
prism get samples/ipv6-udp.bin 'dns.answers[0].ttl' -f ipv6
prism detect samples/universal.macho
prism get samples/universal.macho 'slices[1].header.architecture'
prism inspect samples/ipv4-tcp.bin --format ipv4
prism get samples/ipv4-tcp.bin tcp.flags.syn -f ipv4
prism locate samples/ipv4-tcp.bin 0 --bit 5 -f ipv4
prism get samples/split.png idat -o json
prism search samples/split.png width
prism get samples/log.json tag -f json
prism hex "01 03 00 00 00 0A C5 CD" --format modbus-rtu
```

- `inspect` 可以给出部分结果。`get` 通过完整路径查询，返回所有同名项。数组从 0 开始，如 `'registers[1]'`。可写 `header.entry` 或 `$.header.entry`。根标量为 `$`。JSON 键含点号时用 `'["a.b"]'`，同名键按出现顺序保留。`search` 搜索已加载的字段。KSY 可用 `get` 按路径展开，或传 `--expand` 展开可达实例后搜索。
- `locate` 的字节偏移从 0 开始，可用十进制或 `0x` 十六进制。物理位从最高位 0 到最低位 7。例中的位 5 落在 `ipv4.ihl`。结果可以同时包含父字段、子字段和交叉引用的范围。
- 区间 `[start, end)` 含起点、不含终点。PNG 示例的 `idat` 对应 `[60,65)` 和 `[77,84)`，中间的 CRC、长度和类型没有算进压缩流。解压值用 `≈` 标出压缩输入包络，精确位置另见 `logical`。
- `hex` 只把参数转换成静态内存缓冲区。普通路径必须是文件，`-` 没有读取标准输入的特殊含义。可把输出接给其他程序。

## 校验与差异

```sh
prism validate samples/split.png samples/universal.macho -o json
prism validate samples/segment.tcp -f tcp
prism validate samples/request.rtu -f modbus-rtu
prism diff samples/header32le.elf samples/header64le.elf --structured
prism inspect samples/log.json -f json --progress -o ndjson --out log-report.ndjson
prism schema @ksy/png
prism get samples/header64le.elf header.entry_point --schema @ksy/elf
```

第二条命令应退出 5。独立 TCP 段缺少用于构造伪首部的 IP 上下文。非零校验和的独立 UDP 与独立 ICMPv6 有同样的限制。若只想查看字段，可使用 `inspect -f tcp`。`validate` 会展开 KSY 的可达实例，要求已执行的检查全部通过并且没有未完成的校验。校验边界由当前描述决定。官方 KSY 仅执行自身及已绑定规则声明的检查。默认 PNG 校验关注块结构和 CRC，不解码像素。IPv4 分片不做跨包重组。RTU 每份输入对应单帧，缺少方向和前序请求时无法核对请求与响应的业务关联。

`diff` 逐偏移比较原始字节，连续差异合并为半开区间。`--structured` 或显式指定格式、描述时，还会按路径和同名序号比较字段的类型、值、范围、枚举标签和字节序。原始大字节字段通常只存范围，判断字节相等请看字节差异。如果某一侧未能选择格式，保留原始字节差异并跳过字段比较。差异本身不改变退出状态。插入一个字节可能导致后面多个位置都被报告。

## 脚本与 CI

| 退出码 | 含义 |
| --- | --- |
| 0 | 请求成功。`inspect` 仍需查看 `validation` |
| 1 | 内部错误 |
| 2 | 参数或用法错误 |
| 3 | 输入损坏、截断、校验失败或查询未命中 |
| 4 | 输入打不开、读失败或检测到文件改变 |
| 5 | 需要选择格式、不支持此能力，或严格校验缺少完整结果 |
| 6 | 字段数、深度、读取、运算、文本、解码等预算耗尽 |
| 7 | 描述、导入、绑定或规则错误 |
| 8 | 输出失败，包含目标已存在 |
| 9 | 任务取消 |

`inspect` 和 `validate` 支持多个文件，依次处理，取最大退出码。`--out` 使用新建语义，已有文件保持不变。若写入中断，应丢弃不完整报告。诊断与进度在 stderr，标准输出只承载请求的结果。`--progress` 报告开始、结束和使用量，较长的解析约每 250 毫秒更新一次。读取量包含回读，不能直接换算成完成百分比。`-o text` 供人阅读。脚本应指定以下机器格式并检查 `version` 和退出码。

| 格式 | 约定 |
| --- | --- |
| `-o json` | 检查、查询、校验返回版本 1 的报告对象，多文件为数组。`fields` 是扁平字段序列，`parent=0` 表示顶层。`checks` 和 `links` 分开存放。仅查询会省略无关检查和关系，校验投影不重复输出字段。 |
| `-o ndjson` | 每行一个版本化对象。每份报告以 `report` 开始，按需跟随 `field`、`link`、`check`，以 `end` 收尾。其他命令如 `formats`、`schema`、`detect`、`diff` 各提供一个结构化结果。 |
| stderr | 机器模式下每条诊断或进度单独一行 JSON。诊断包含稳定代码、类别和消息，解析阶段还带字节位置，适用时带描述位置。可能在生成报告前就失败。 |

`status` 描述读取是否成功，`validation` 独立记录 `passed`、`failed`、`unchecked` 或 `incomplete`。每次检查的字段 ID 只在本报告内有效。字节字段可用 `content_len` 指示排除终止符和填充后的有效前缀，`spans` 仍表示完整存储范围。JSON 数字保留为字符串形式的原始词法值，避免丢失大整数精度。解析二进制整数的客户端应保留 64 位精度。机器格式允许增加字段，消费者应忽略未知字段。

## 预算

| 选项 | 默认值 | 计量 |
| --- | ---: | --- |
| `--max-fields` | 100000 | 字段事件数 |
| `--max-depth` | 48 | 嵌套或解析依赖深度 |
| `--max-steps` | 64000000 | 解析器计费步骤 |
| `--max-read` | 1073741824 | 解析逻辑读取字节数，回读也计入。探测另以此值和 4096 中的较小者为上限 |
| `--max-diagnostics` | 256 | 非致命诊断数，终止原因可另附一条 |
| `--max-text` | 16777216 | 宿主文本与路径等数据的预算，单位为字节 |
| `--max-decoded` | 33554432 | 描述解压的累计字节预算 |

这些是分项限制。实际进程内存还包括已保留的字段、索引、解释器和输出缓冲。可移植布局的容器嵌套最多 96 层，规则调用最多 104 层且共享保存槽。宿主 KSY 解释器另有 48 层调用上限。执行指令消耗步数，旧版精确的资源计数可能发生变化。调高一项不会解除其他限制。只有在确认资源充足后再提高预算。例如，用含有大量符号的 Linux ELF 文件检查官方描述时，可以先按需查询，再做完整展开。

```sh
prism inspect samples/header64le.elf --schema @ksy/elf
prism validate path/to/large.elf --schema @ksy/elf --max-fields 400000 --max-text 67108864
```

## TUI

`prism tui samples/split.png --lang zh-CN` 启动终端。也可带 `-f`、`--schema`、`--rules` 与预算参数。CLI 和 TUI 各自管理当前进程中的会话，退出后无需关闭服务。

**选择格式**　列表同时包含默认描述和四份内嵌 KSY。启动后只探测，按 `Enter` 才解析。用方向键、`Tab` 或翻页键选择，也可输入格式 ID、别名、编号或 `@ksy/ID` 筛选，`Backspace` 删除字符。筛选为空时用 `s` 加载自定义描述，`q` 退出。`F2` 切换语言。按 `Esc` 关闭列表，保留当前数据或原始字节。

**浏览数据**　关闭列表后可使用以下按键。

| 按键 | 操作 |
| --- | --- |
| `?`、`i` | 快捷键说明、切换语言 |
| 方向键或 `h j k l`，`Home End PgUp PgDn` | 移动或翻页。`Tab` 切换字段和十六进制区 |
| `Enter`、空格 | 在树中折叠或展开，在惰性实例上请求解析 |
| `/`、`n`、`N` | 搜索路径或内容，跳转到下一个或上一个命中 |
| `g`、`x`、`r` | 跳到字节或位（如 `0x0:5`）、切换来源片段、跟随关联。多条关联用 `n` 和 `N` 切换 |
| `p` | 查看来源、限额和实际用量、描述版本、依赖及规则。上下键滚动 |
| `v`、`d`、`a` | 查看校验和诊断、跳到下一条诊断、展开全部可达实例 |
| `f`、`s` | 重新打开完整格式列表，或按路径或 `@ksy/ID` 选择描述 |
| `e` | 导出到新的 JSON 或 NDJSON 文件，报告包含诊断 |
| `Esc`、`q`、`Ctrl+C` | 关闭当前提示或退出。后台解析时可以取消 |

一次重选或展开会依据同一静态输入重新求值。若源文件发生变化，请重新打开。
