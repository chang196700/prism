# Prism 格式清单

这里是发行格式的唯一来源。[manifest.toml](manifest.toml) 指定入口和版本。默认探测、结构、映射、诊断和校验全部在描述里。`prism-formats` 将清单编译成可裁剪的数据，`prism-layout` 执行只读指令。正式格式没有手写 Rust 模块、生成的 Rust 代码或按名称分派的后备实现。

随程序分发的 30 个布局详见[格式指南](../docs/formats.md)。按 `prism formats -o json` 核对实际构建与别名。

| 分类 | DSL 入口 | 自动识别 |
| --- | --- | --- |
| 可执行与模块 | [elf](elf.prism)、[mach-o](mach-o.prism)、[pe](pe.prism)、[wasm](wasm.prism) | 是 |
| 图片与声音 | [png](png.prism)、[jpeg](jpeg.prism)、[gif](gif.prism)、[bmp](bmp.prism)、[webp](webp.prism)、[wav](wav.prism) | 是 |
| 归档 | [tar](tar.prism)、[zip](zip.prism)、[gzip](gzip.prism) | 是 |
| 固件与设备树 | [uf2](uf2.prism)、[uimage](uimage.prism)、[dtb](dtb.prism) | 是 |
| 离线抓包 | [pcap](pcap.prism)、[pcapng](pcapng.prism) | 是 |
| 裸网络报文 | [ethernet](ethernet.prism)、[arp](arp.prism)、[ipv4](ipv4.prism)、[ipv6](ipv6.prism)、[tcp](tcp.prism)、[udp](udp.prism)、[icmp](icmp.prism)、[icmpv6](icmpv6.prism)、[dns](dns.prism) | 手选 |
| 工业协议 | [modbus-rtu](modbus-rtu.prism)、[modbus-tcp](modbus-tcp.prism) | 手选 |
| 文本 | [json](json.prism) | 手选 |

网络入口按需导入 [link_layer](link_layer.prism)、[address_resolution](address_resolution.prism)、[internet](internet.prism)、[network](network.prism)、[datagrams](datagrams.prism)、[control](control.prism) 和 [dns_message](dns_message.prism)。WebP 与 WAVE 共享 [riff](riff.prism)。共用规则不能独立探测。官方 [ELF](ksy/executable/elf.ksy)、[PNG](ksy/image/png.ksy)、[IPv4](ksy/network/ipv4_packet.ksy) 和 [TCP](ksy/network/tcp_segment.ksy) 的 KSY 入口均需手动选择。

只有在前缀和总长能提供可靠、具有区分度的特征时才写 `probe`。不能仅凭版本位、文件扩展名、合法长度、字符起始或校验通过就认定格式。一次命中可能直接触发 CLI 解析。设计依据见 [ADR-S07](../docs/adr/README.md)。

## 增加一个格式

1. 参考 [record.prism](../samples/record.prism) 写一个 `layout`。[语言指南](../docs/layout.md) 列出支持的语法。用 `prism hex "50 52 00 02 41 42" --schema samples/record.prism` 在构建前检查示例。
2. 将示例复制为 `formats/record.prism`，在清单末尾增加下面的条目。使用新的 ID，不要复用现有名称或别名。
3. 重新执行 `cargo build --release --locked`。用 `prism formats -o json` 查看实际选择的条目和指纹。再用 `prism hex "50 52 00 02 41 42" -f demo-record` 验证。只复制程序到其他机器即可使用。
4. 为正式提交补充正常、截断、损坏、限额和误探测样本。给新诊断在 [zh-CN.tsv](zh-CN.tsv) 中添加一行，每行写稳定代码、一个制表符和中文消息。运行 `cargo test --workspace --all-features --locked`。

```toml
[[format]]
id = "demo-record"
version = "1.0"
description = "record.prism"
```

| 清单键 | 约束 |
| --- | --- |
| `id`、`version`、`description` | 必填。ID 与 `layout` 名一致，路径相对本目录。修改公开字段、参数或语义要评估版本兼容性。 |
| `aliases` | 可选字符串数组，和所有已注册名称共享唯一性约束。 |
| `group` | 可选 Cargo 数据分组。省略时随 `all` 分发。若需要新的独立裁剪开关，给相关 Cargo 清单增加同名 feature 及转发。 |
| `number` | 可选的 C v1 直接入口编号。1 至 31 中保留 7 给会话的显式描述。0.4 已占用全部可用位。已有编号不得重排。为新的描述省略此项。未分配编号的格式可由 SDK、CLI、TUI 按名称选择。 |
| `ksy` | 对应的官方读取入口，相对 `formats/ksy`。完整构建自动收集可达导入，按路径去重。`--schema @ksy/ID` 显式选用它。 |
| `sample` | 相对 `samples/` 的测试样本。构建器把它写入单独的示例测试数据，产品库不链接该数据。 |

对外分发时同步更新 [catalog.tsv](../fixtures/catalog.tsv) 的样本、C 编号（无编号填 `-`）、是否允许自动识别和官方 KSY 模块数，更新 [样本生成器](../tools/samples.py)、相应测试和 [中文诊断](zh-CN.tsv)。该 TSV 仅供默认发行版的验收和打包，独立自定义清单不依赖它。

## 分发与更新

- 全功能程序包含已编译的描述以及 [KSY 闭包](ksy/README.md)。构建器只产生数据文件。删除发行目录中的源描述不会影响默认运行。内嵌只简化交付，不能保密。
- `--schema <本地路径>` 是用户指定的独立入口。程序不会扫描工作目录，不会由同名文件覆盖内嵌格式。使用 `./@ksy/...` 可显式访问以该保留前缀命名的本地路径。
- 单独更新一份外部描述可立即试读。更改内嵌版本需重新构建。`python3 tools/test_catalog.py` 在临时目录中替换整个清单，修改共享规则，隐藏源码并验证探测、别名、读取和指纹变化。它还构建两个探测条件重叠的入口，检查唯一候选和需要消除歧义时的 CLI 行为。
- 更新官方 KSY 时按[兼容性流程](../docs/schemas.md)核对原始摘要、导入、覆盖与规则绑定。`icc-types-test.ksy` 仅用于测试额外的 ICC 类型，不进入发行清单。
