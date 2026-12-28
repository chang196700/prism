# 声明式格式与兼容性

默认格式使用[可移植布局](layout.md)，`layout` 编译到与无堆设备共用的指令。下文说明 `frame` 和 KSY 的宿主解释路径。两种 Prism 语法都使用 `.prism` 后缀，首个有效声明决定编译方式。`layout` 使用自身的 `check` 和 `import`，不应用这里的 `--rules` 绑定。

## 从 4 字节帧开始

`samples/frame.bin` 为 `A2 41 42 FF`。下例摘自 [frame.prism](../samples/frame.prism)。

```text
frame sample msb_first be {
  flags   bits[4]
  length  bits[4]
  payload bytes[length]
  tail    u8 expect 0xFF
}
```

第一字节的两个半字节给出标志与载荷长度，末尾字节必须等于 255。对照 [frame.ksy](../samples/frame.ksy) 可以看到同一个帧的两种写法。用以下命令分别读字段、查看位置和触发校验失败。

```sh
prism get samples/frame.bin length --schema samples/frame.prism
prism locate samples/frame.bin 0 --bit 7 --schema samples/frame.ksy
prism hex "A2 41 42 00" --schema samples/frame.prism -o json
```

末条命令退出 3。CLI 将报告写到 stdout，把诊断连同输入位置和定义位置写到 stderr。

### Prism DSL v1

每份 UTF-8 文本包含一个 `frame 名称 [msb_first|lsb_first] [be|le] {`，逐行书写字段，单独一行 `}` 结束。默认最高位优先、大端。`#` 引出行内注释。标识符区分大小写，字段名唯一，表达式引用已定义字段。单帧至多 8192 个字段声明。

| 写法 | 语义 |
| --- | --- |
| `u8 u16 u32 u64`、`i8 i16 i32 i64`、`f32 f64` | 宽度以位为单位。无符号多字节数也可用 `u16le`、`u32be` 等后缀 |
| `bits[1]` 至 `bits[64]` | 按位读取，可跨字节 |
| `bytes[length]`、`utf8[length]`、`bytes[*]` | 有界字节、UTF-8、当前输入剩余内容 |
| `word u16le repeat count`、`extra u8 if flags == 3` | 按次数重复或条件读取 |
| `copy u8 at 0`、`total = length + 2` | 指定位置读取、计算字段 |
| `tag u8 expect 0xA2`、`count u8 require _ <= 20` | 等值和谓词校验，`_` 为当前值 |

本版 DSL 聚焦平面帧、位域和有界重复。需要导入、嵌套类型、动态选择和按需实例时可以直接写 KSY。两条入口都编译为类型、字段、表达式和检查的内部表示，由同一个解释器输出统一事件。描述不执行外部命令。

## KSY 读取

完整程序内嵌原始 KSY 数据。`prism schema @ksy/ipv4` 列出 6 个模块，`@ksy/png` 有 3 个模块，`@ksy/elf` 和 `@ksy/tcp` 各 1 个。跨入口按路径去重后共 10 份。对应的磁盘入口和内嵌入口使用同一套检查、依赖解析、规则与指纹计算。内嵌描述使用固定根目录，不能同时指定 `--schema-root`。导入不存在时直接返回描述错误。`Schema::from_ksy_bundle` 支持用应用提供的逻辑路径和文本构造自己的内存闭包。

- 入口用 `--schema path.ksy` 指定。`prism schema path.ksy -o json` 查看依赖、版本指纹和规则。`--schema-root` 可指定共同导入根目录，默认是入口文件所在目录。`/network/name` 按描述根目录解析，也支持直接从 `network` 子目录加载官方描述。导入只读取根目录内的本地 KSY 文件。内存构造的单份描述不加载导入。
- 依赖闭包最多 64 个模块、合计 4 MiB，每个模块最多 128 个直接导入。相同文件按规范路径去重。模块重名、越界、YAML 别名、显式标签、重复映射键及未支持的读取构造会被拒绝。读取期间应保持描述目录与数据文件稳定。
- 默认只求值读取需要的实例，其余以 `lazy` 字段呈现。`get`、TUI 的回车或者 SDK 的 `Session::expand` 只请求指定路径。`--expand`、`validate` 和 TUI 的 `a` 会遍历可达实例。按需实例依赖循环、无进展重复、越界、无效算术、破损压缩和容量超限均应得到诊断。
- 支持固定和动态字节序、位读取、枚举、参数、条件与类型分支、定次重复与结束条件、位置和计算实例、受限子流、跨模块引用、文本解码和 zlib。字段的字节范围指向原始输入。解压后逻辑位置不等同于原始位置。`approximate=true` 标明压缩包络。
- 除[通用资源预算](cli.md)外，条件未命中的字段、参数等解释器辅助状态累计最多 `4 × max_fields + 256` 项，避免只生成少量可见字段时仍无限积累状态。超限按退出码 6 处理。
- 兼容承诺的基线为[锁定的十个描述](../formats/ksy/README.md)。不承诺任意版本的完整 KSY 语言、用户提供的处理器或写入代码生成。Prism 布局校验与 KSY 自身定义的校验范围相互独立。

## 校验规则与升级

```sh
prism validate samples/frame.bin --schema samples/frame.ksy --rules samples/frame.rules
prism validate samples/frame.bin --schema samples/inline.ksy
prism schema samples/frame.ksy --rules samples/frame.rules -o json
```

建议用单独的 [规则文件](../samples/frame.rules) 跟踪未修改的上游 KSY。自有描述也可写入顶层 `-prism: |` 文本块，见 [inline.ksy](../samples/inline.ksy)。本版仅支持静态 `require` 检查，最多 256 项。作用域是入口记录，命名冲突会同时报告原定义与当前定义的位置。去掉显式名称时按表达式生成标识。

```text
require length_ok: byte_len(payload) == length
require flag_ok: flags == 10
```

若需跨版本复用，在首个有效行加入 `bind 模式 指纹`。指纹来自事先审核过的 `prism schema` 报告。不要在每次运行时从待测文件自动重取期望值。无 `bind` 的规则按本次明确选择加载，不推定为已审核的版本。

| 模式 | 接受条件 |
| --- | --- |
| `exact` | 入口和全部模块原文锁定，包括注释、排版和换行。给内嵌规则自锁会产生自引用，应在外置文件使用 |
| `normalized` | 对 KSY 结构计算指纹，忽略 YAML 注释、布局和内嵌规则内容。表达式文本与有意义的序列顺序仍要匹配 |
| `compatible` | 作者显式绑定保守兼容投影。允许无引用的独立纯计算实例变化，规则依赖被排除的实例时拒绝绑定。其他改动需重新审核 |

`frame` 描述的三类指纹都取原文摘要。`layout` 使用含导入在内的整个闭包指纹。指纹仅用于判断一致性，不代表作者身份。模块、规则及其摘要保存在描述清单中。机器报告的 `checks[].rule_index` 从零开始，对应 `schema.rules` 中的规则。失败时通过 `definition` 查找定义位置，通过 `field` 查找表达式实际读取的最后一个字段。没有访问任何字段时该 ID 为 0。短路跳过的操作数不参与定位。

## 如何复验兼容范围

```sh
cargo test --locked -p prism --no-default-features --features schema --test coverage -- --nocapture
```

[28 个测试输入](../fixtures/ksy/matrix.json)由[生成脚本](../tools/ksy_vectors.py)构造，含两种位宽和大小端、PNG 颜色与元数据、EXIF、ICC、IP 嵌套、ICMP、UDP、TCP 选项等情形。单独的 ICC 测试入口引用 PNG 正常分支不使用的定义。禁用内嵌清单后执行解释器，核对 222 处具体字段断言、原始边界、解压映射和未展开实例数。测试同时比对[逐项见证表](../fixtures/ksy/witnesses.tsv)。

仪表记录字段声明、条件真假结果、显式选择及字节序分支。1107 项中实际执行 1103 项。剩下 4 项是锁定 ELF 描述中 `ofs_start < 0` 的真分支，`ofs_start` 直接取自非负流位置 `_io.pos`。测试从语法结构验证不可能条件，要求实际缺失集合与其完全相同。这里统计的是声明和分支结果，不代表所有输入组合或全部 KSY 语义都已穷举。

独立复核使用 `sh tools/check-reference.sh`，具体依赖见[开发指南](development.md)。在同一语料上，用 Kaitai 编译器 0.11.0 生成 Python 读取器，展开实例，逐路径核对标量、对象、数组、引用和原始或解码字节。当前基线有 8526 个匹配条目。此步骤不参与正常读取。

更新上游时先审核差异和导入闭包，再更新原文、`SHA256SUMS`、用例及规则指纹。用 `PRISM_COVERAGE_OUT=target/new-witnesses.tsv` 临时导出并逐项比较。核对新增和移除的构造、不可达证明和预期值后才替换已提交基线。
