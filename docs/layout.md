# 可移植 Prism DSL

`layout` 适合需要在无堆环境和桌面共享的静态描述。它使用逐行语句、纯表达式和明确的字节坐标。既有 `frame` 语法和 KSY 的导入、实例、规则绑定见[宿主描述指南](schemas.md)。这三种入口都产生相同的字段、关联和诊断事件。

## 试读一个描述

以下是 [record.prism](../samples/record.prism) 的主体。

```text
layout demo-record {
  probe medium "PR record prefix" if available >= 2 && be(0,2) == 'PR'
  field root.signature = bytes(0,2)
  check demo.signature(last,0) "expected PR" : be(0,2) == 'PR'
  field root.length = uint(2,2,0)
  field root.payload = bytes(4,length)
  check demo.length(payload,2) "unexpected trailing bytes" : size == 4 + length
}
```

```sh
prism schema samples/record.prism -o json
prism hex "50 52 00 02 41 42" --schema samples/record.prism
prism hex "50 52 00 03 41 42" --schema samples/record.prism -o json
```

第一帧的 `payload` 覆盖 `[4,6)`。第二帧声明了三个载荷字节，实际只有两个。检查返回退出码 3，保留签名和长度，错误带输入偏移与描述行号。确认无误后，可将描述加入[内嵌清单](../formats/README.md)。

## 文件与执行顺序

- 使用 UTF‑8，每行一条语句。空行和以 `#` 起始的整行注释被忽略。`layout format-id {` 是唯一入口。闭合括号单独一行，条件分支用 `} else if 条件 {` 或 `} else {`。
- `import network` 必须紧随入口声明，加载同目录的 `network.prism`。只允许标识符形式的模块名。导入文件提供 `rule 名称 {` 块，不能继续导入。目标规范路径必须处于描述根目录内。`Schema::from_dsl` 只读单个内存文本，不访问文件系统。
- `probe high|medium|low "依据" if 表达式` 写在导入之后，按顺序取首个成立条件。输入仅限前缀，`available` 是实际可用字节数，`size` 是完整输入长度。用短路表达式先检查范围。没有可靠签名就省略这条声明，保留手动选择。只要是唯一命中项，CLI 就会选用，包括 `low`。不能用低置信度代替手动模式。相同前缀可能属于不同格式时，需检查更多证据，参见 [Mach-O 通用二进制](../formats/mach-o.prism)。
- `param selection = 0` 等参数写在探测之后、首条普通语句之前。调用方使用 `descriptor.with_parameters(&[("selection", 1)])` 传入。CLI 与 TUI 启动时可用 `-f elf --param selection=1` 设置内嵌入口的参数。值为 `u64`。重复或未知参数在发出字段前失败。参数在执行中只读。
- `let n = 表达式` 声明寄存器，`set n = 表达式` 改写可写寄存器。寄存器按编译顺序声明，整个描述及其规则共用名称空间。调用者应在可能使用的每条分支初始化变量。读取尚未赋值的寄存器报告 `layout.unset`。`root` 为顶层父 ID 0，`last` 为最近发出的字段 ID，`size` 和 `available` 在解析阶段均为输入长度。
- `if 条件 {` 以非零为真。`while 条件 by i {` 每轮完成后要求 `i` 严格递增，否则停止并报告 `layout.progress`。每次循环都受总步数限制。
- `call name` 执行入口之后或导入文件中的具名规则。`call name save owner,start,index` 返回时恢复列出的值，其他寄存器的改变保留。编译器自动保护循环进度。`enter` 与 `leave` 显式计入嵌套深度。`enter "错误提示"` 可自定义超限消息。参见 [json.prism](../formats/json.prism) 中的递归容器。

- `attempt name` 与 `call` 使用相同的 `save` 约定，适合外层已确认下一条记录起点的场景。被调规则中失败的 `assert` 或 `bounds` 会发出错误，在恢复调用深度、循环变量、指定寄存器并清空文本暂存区后回到调用点。已发出的事件保留，整体检查仍失败。该边界不能嵌套，普通读取失败、算术错误、I/O、取消、输出和资源限制仍会退出。建议先在外层验证记录长度，在内层所有可变区间前使用 `bounds(at,n,record_end)`。参见 [pcap](../formats/pcap.prism)。

## 字段和映射

`field parent.key = uint(位置,宽度,字节序)` 创建一个字段。父参数为已发出的 ID。数值、布尔、位域和点分数值默认将结果写入同名寄存器，其他类型写入字段 ID。`as 名称` 可指定目标，`as _` 丢弃寄存器结果，`_` 只能写入。`last` 始终保存新 ID。字段寄存器可在循环中复用。

`field list[i] = object(at,n) as entry` 发出数组项。`field owner[start,n] = ...` 以输入中带引号的词法范围生成动态键。`n=0` 时使用数组下标 `start`，顶层使用 `$`。重复键仍有各自的字段 ID 和键跨度。

| 字段形式 | 解释 |
| --- | --- |
| `object(at,n)`、`array(at,n)`、`bytes(at,n)` | 仅发布物理范围。子项可以在别处。 |
| `uint(at,n,le)`、`unsigned(at,n)` | 读取 1 至 8 字节无符号值。`le` 取 0 为大端，1 为小端。后者按大端读取，不附加字节序标签。 |
| `int(at,n,le)` | 读取 1 至 8 字节补码整数。字段为有符号值，表达式寄存器保留原始位模式。例如 `int(0,4,1)` 的 -1 在寄存器中为 `0xffffffff`。 |
| `number(at,n,value)` | 将计算所得的无符号数关联到指定原始范围。例如变长整数和由多个子字段得到的计数。 |
| `hexstr(at,n,group)` | 最多 64 字节，小写十六进制。每 `group` 字节插入冒号，0 连写，分组上限 64。 |
| `composed(at,n)` | 从当前文本暂存区发布 UTF-8 计算值。编码无效时保留该范围的字节。 |
| `bits(at,bit,width)` | 从字节内高位 0 至低位 7 计数，可跨字节，宽度 1 至 64。单个位发布布尔，其他宽度发布整数。 |
| `dotted(at,n)` | 保留大端无符号值，显示十进制字节组成的点分标签。 |
| `utf8(at,n)`、`preview(at,n)` | 最多 256 字节 UTF‑8。前者超长或编码错误时报错，后者改为原始字节。 |
| `text(at,n,"标记")` | 发出与指定原始范围关联的计算文本。 |
| `quoted(at,n)`、`decimal(at,n)` | 标记带双引号、采用 JSON 转义的字符串词法范围或十进制数字原文。语法校验写在描述中，宿主投影保留数字的精确文本。 |
| `bool(at,n,value)`、`null(at,n)` | 关联原始范围的布尔值或空值。 |

`reset_text()` 清空共享暂存区。`append_text(at,n,separator)` 追加输入片段。已有内容时先插入指定字节，256 表示不插入。总长度含分隔符最多 256 字节，超出即报告资源限制。`call` 不保存暂存区。用 `segment` 或 `link` 标注跨区间来源，参见 [DNS 压缩域名](../formats/dns_message.prism) 和 [TAR 路径](../formats/tar.prism)。

`bounds(at,n)` 检查半开区间。第三参数可进一步约束子区间的结束位置，最远不超过源长度。`finish(id,at,n)` 完成先前发布的容器，`segment(id,at,n)` 追加物理片段，`link(from,to,"relation")` 建立关系。可参考 [PNG 的非连续 IDAT](../formats/png.prism) 和 [ELF 的节名引用](../formats/elf.prism)。

## 表达式和校验

表达式使用无符号 64 位数。支持十进制、`0x` 十六进制、`true`、`false` 和长度为 1 至 8 字节的大端字面量。支持算术、位操作、比较、短路 `&&` 与 `||`、`条件 ? 真值 : 假值`。加减乘溢出、除零、非法移位和越界读取都会停止执行。位移结果按 64 位保留。建议给掩码和复合条件加括号。

| 函数 | 含义 |
| --- | --- |
| `byte(at)`、`be(at,n)`、`read(at,n,le)` | 读取一个字节、大端整数或指定字节序整数。 |
| `peek(at)`、`utf8_width(at)` | 有界前瞻到末尾时返回 256。后者返回一个 UTF‑8 标量的字节数，非法编码返回 0，不完整的多字节序列报告截断。 |
| `skip(at,set)`、`skip_range(at,lo,hi[,except])` | 跳过集合内字节，或范围内且未被排除的字节。均返回停止位置。集合由打包的字节给出，例如 `' \t\r\n'`。 |
| `scan(at,n,byte)` | 在区间内查找单字节，返回相对偏移，未找到返回 `n`。 |
| `radix(at,n,base)` | 解析最多 64 位文本数字，进制 2 至 36，非法数字返回 `u64::MAX`。 |
| `min(a,b)`、`max(a,b)`、`between(x,lo,hi)`、`oneof(x,a,...)`、`alpha(b)` | 最小、最大、闭区间判断、集合判断、ASCII 字母判断。 |
| `crc(at,n,poly,init,xor)` | 低位优先的反射式 CRC，描述给出反射多项式、初值及最终异或值。 |
| `same(at,other,n)` | 校验两个范围后分块比较同长度字节。 |
| `sum8(at,n)` | 逐字节无符号累加，返回总和，不截断为八位。 |
| `sum16(at,n,seed)`、`fold(value)` | 按网络序累加 16 位字，奇数尾字节低位补零，回卷进位。后者仅做回卷。 |

`check code(owner,offset) "说明" : 条件` 记录校验，失败时发出可恢复错误。`assert` 失败时终止。`warn` 和 `info` 在条件成立时发出能力或范围提示。诊断位置包含描述模块和行号。对调用者传入的任意源码，宿主负责将诊断索引解析为该源码的代码和文本。`layout` 自身使用这些指令或导入规则，`--rules` 的绑定语法供 `frame` 和 KSY 使用。

## 资源与兼容性

每份描述及导入总计最多 4 MiB、64 个模块。寄存器包含保留和循环临时值，共 128 个。表达式栈 64 个值，调用栈最多 104 次且共享 640 个保存槽。每次调用消耗返回位置及需要保存的寄存器。嵌套检查取 `--max-depth` 与 96 的较小值。探测前缀最多 4096 字节，每份探测另有固定读取和步数限额。宿主还限制字段、文本、附加事件和诊断数量。

`PLV1` 是构建器与执行器之间的内部数据布局。长期保存可编辑的源描述及清单指纹，随对应引擎重新构建。外部加载只接受源文件。`layout` 指纹包含原文及导入，修改注释也需要重新核对。规范化和兼容指纹当前与精确指纹相同。KSY 的规则绑定另有独立的版本约定。
