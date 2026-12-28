# Prism 0.4 · 格式与协议

当前发行版包含 **30 个 Prism DSL 入口**。另有 4 个同格式的 KSY 入口可显式选择。所有入口均为静态只读检查。用 `prism formats -o json` 可以查询本机构建的 ID、别名、版本、指纹、自动识别和无堆能力。路径中的数组下标从 0 开始。下文样本均随二进制包提供。

- **18 个签名入口**。文件开头满足相应条件时参与自动探测。CLI 仅在唯一命中时解析。没有命中或存在多个候选时返回 5，并提示指定格式。TUI 先显示候选及全部其他入口，按 `Enter` 后才启动解析。
- **12 个手选入口**。裸帧、协议消息和 JSON 需要 `-f ID`。这条规则不影响封装内的分层读取。例如以太网类型和 IP 协议号可以明确下一层协议。用户可以单独关闭抓包内容或 DNS 的展开。
- **检查范围**。`inspect` 允许展示未完成校验的数据。`validate` 遇到明确错误返回 3，缺少校验上下文或描述显式报告未完成时返回 5。`passed` 只覆盖所选描述执行的检查。预算和其他退出码见[使用手册](cli.md)。

## 可执行文件与模块

| 签名入口 | 试读样本和字段 | 覆盖范围 |
| --- | --- | --- |
| `elf` | `header64le.elf` → `header.entry` | 32/64 位、大小端、程序头、节头、扩展计数、节名 |
| `mach-o` | `universal.macho` → `slices[1].header.architecture` | 单架构与通用文件、加载命令、节与符号预览，详见 [Mach-O](mach-o.md) |
| `pe` | `header32.pe`、`header64.pe` → `optional.kind` | PE32、PE32+，DOS 头、机器类型、可选头、节、数据目录、导入和导出、证书记录 |
| `wasm` | `module.wasm` → `sections[2].entries[0].name` | 核心模块 v1，节顺序、无符号 LEB128、函数签名、导入导出、内存、函数体范围、定制节 |

```sh
prism inspect samples/header64.pe
prism get samples/header64.pe header.architecture
prism get samples/header64.pe 'sections[0].name'
prism get samples/module.wasm 'sections[2].entries[0].name'
```

PE 别名有 `pe32`、`pe64`、`exe` 和 `dll`。自动识别同时要求 DOS 标记和由 `e_lfanew` 指向的 PE 签名落在 4096 字节探测前缀中。更长的 DOS 存根请直接用 `-f pe`。`optional.address_of_entry_point` 是映像相对虚拟地址，`entry_point` 只在能映射回文件时指向入口首字节。证书目录采用文件偏移。部分目录只提供范围，`trailing_data` 表示节与符号表之后的文件数据，其中可能包含证书。程序不会执行文件、反汇编、判断签名可信度或提取安装包中的其他组件。[PE 格式规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

WebAssembly 保留原始节载荷和指令。复杂扩展类型可能只提供字节范围。`validate` 检查容器、声明数量和部分内部结构，不进行指令类型验证或实例化。[WebAssembly 二进制模块](https://webassembly.github.io/spec/core/binary/modules.html)

## 抓包与网络分层

| 入口 | 试读样本和字段 | 覆盖范围 |
| --- | --- | --- |
| `pcap` 自动 | `dns.pcap` → `packets[0].ethernet.vlans[0].id` | 大小端、微秒和纳秒、链路类型、快照长度、原始和捕获长度、显式帧尾范围 |
| `pcapng` 自动 | `dns.pcapng` → `blocks[2].dns.answers[0].name` | 独立字节序的节、接口、选项、增强包、简单包、旧包块，核对首尾长度 |
| `ethernet` 手选 | `vlan-dns.eth` → `ethernet.src` | MAC、堆叠 VLAN、EtherType，IPv4、IPv6 和 ARP 分派 |
| `arp` 手选 | `request.arp` → `sender_hardware` | 可变硬件和协议地址宽度、请求与响应地址 |
| `ipv4` 手选 | `ipv4-tcp.bin` → `tcp.flags.syn` | 首部、选项、校验和、分片边界、TCP、UDP、ICMP |
| `ipv6` 手选 | `ipv6-udp.bin` → `ipv6.extensions[0].kind` | 逐跳、路由、分片、认证、目的选项扩展头，TCP、UDP、ICMPv6 |
| `tcp` 手选 | `segment.tcp` → `dst_port` | 标志、序号、窗口、选项、载荷 |
| `udp` 手选 | `segment.udp` → `dns.header.id` | 数据报范围、校验和、DNS 和 mDNS 消息 |
| `icmp` 手选 | `echo.icmp` → `sequence` | 类型、代码、校验和、回显及常见差错字段 |
| `icmpv6` 手选 | `echo.icmp6` → `identifier` | 回显、常见差错、邻居请求与通告的固定字段 |
| `dns` 手选 | `answer.dns` → `answers[0].name` | 四个区段、带压缩的域名、A、AAAA、CNAME、NS、PTR、MX、SRV、TXT，其他数据保留原始范围 |

```sh
prism get samples/dns.pcapng 'blocks[2].dns.answers[0].name'
prism get samples/dns.pcap 'packets[0].ethernet.vlans[0].id'
prism get samples/ipv6-udp.bin 'dns.answers[0].ttl' -f ipv6
prism inspect samples/answer.dns -f dns
prism inspect samples/dns.pcapng -f pcapng --param decode_packets=0
prism tui samples/dns.pcapng --lang zh-CN
```

前三条分别得到 `"example.org"`、`7` 和 `300`。`pcapng` 的 `blocks` 按全部块计数，示例的前两块分别是节头和接口。时间戳保留接口的原始计数，接口选项 `tsresol` 可用于解释精度。读取支持 Ethernet、RAW、IPv4、IPv6、Linux cooked v1/v2。其他链路、采集时被截短的内容和未知块保留字节。子协议触发断言或范围错误时，若外层记录边界仍然可信，下一包可以继续解析。损坏的外层长度、资源超限和 I/O 失败会停止读取。[pcap 文件布局](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-06.html) · [pcapng 块与接口](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-05.html)

裸 TCP、带非零校验和的裸 UDP 和裸 ICMPv6 缺少构造伪首部的上下文。可用 `inspect` 查看，完整校验应输入包含它们的 IP 报文。分片只展示当前片，暂不重组、跟踪连接或处理 IPv6 超长载荷。带路由选项且无法确认最终目的地址时会跳过依赖该地址的校验。IPv6 地址按八组完整十六进制显示。抓包中可能存在硬件校验卸载造成的校验值差异。[ARP](https://www.rfc-editor.org/rfc/rfc826.html) · [IPv6](https://www.rfc-editor.org/rfc/rfc8200.html) · [UDP](https://www.rfc-editor.org/rfc/rfc768.html) · [ICMP](https://www.rfc-editor.org/rfc/rfc792.html) · [ICMPv6](https://www.rfc-editor.org/rfc/rfc4443.html)

DNS 入口接受一条消息。UDP 任一端口为 53 或 5353 且载荷至少 12 字节时，默认尝试展开 DNS。若实际承载其他内容，可传 `--param decode_dns=0`。域名压缩偏移相对消息开头，`labels` 同时指向本处和各被引用的后缀，`name` 关联对应的标签集合。向前引用、越界和过长域名会报错。[DNS 消息与压缩](https://www.rfc-editor.org/rfc/rfc1035.html)

## 工业协议和结构化数据

| 手选入口 | 试读样本和字段 | 覆盖范围 |
| --- | --- | --- |
| `modbus-rtu` | `request.rtu` → `quantity` | 一帧 RTU，CRC-16、长度、功能 03 请求和响应、异常帧 |
| `modbus-tcp` | `request.mbap` → `mbap.transaction_id` | 一个完整 MBAP 应用数据单元，事务、单元、长度、功能码 1–6、15、16、22、23 的常用请求、响应和异常 |
| `json` | `log.json` → `tags[1]` | UTF-8、转义、代理对、重复键、保留数字原文 |

```sh
prism get samples/request.mbap quantity -f modbus-tcp
prism hex '00 12 00 00 00 07 01 03 04 00 0A 00 2B' -f mbtcp --param direction=3 --param request_transaction=18 --param request_unit=1 --param request_count=2
prism inspect samples/log.json -f json
```

`modbus-tcp` 从 MBAP 首部开始，不带 IP/TCP 首部。一段 TCP 数据可能包含半条或多条消息，当前不会将任意 TCP 载荷当作完整的 Modbus 消息。`direction=0` 按结构判断，`1` 指请求，`2` 指响应，`3` 按给定请求上下文核对响应。读写数量在适用时比较。请求和响应都能成立时保留 `ambiguous` 或 `request_or_echo`。不支持的功能只展开 MBAP 和原始数据。RTU 的方向参数适用于功能 03，关联请求时使用 `request_unit`、`request_count`。[Modbus 应用协议](https://www.modbus.org/file/secure/modbusprotocolspecification.pdf)

## 归档与压缩

| 签名入口 | 试读样本和字段 | 覆盖范围 |
| --- | --- | --- |
| `zip` | `demo.zip` → `entries[0].name` | 单卷 ZIP、ZIP64、中央目录、本地头、数据描述符、名称与长度一致性 |
| `gzip` | `hello.gz` → `header.name` | 标志、额外字段、可选名称和注释、可选头 CRC、尾部 CRC 和原始大小 |
| `tar` | `demo.tar` → `entries[0].path` | 512 字节块、八进制及正值 base-256 大小、头部校验和、前缀、填充与结束块 |

ZIP 的 `entries[i].content_checked` 只在未加密、原样存储的成员执行内容校验时为真。压缩或加密成员只做容器检查。GZIP 可校验仅含未压缩 DEFLATE 块的单成员流。对压缩或串接成员，`content_checked=false`，`validate` 返回 5，尾部展示最后八字节。TAR 的自动探测需要 `ustar`，较早格式可手动选择。PAX 与 GNU 扩展作为独立成员显示，不应用所有路径或稀疏文件语义。整个流程不解包到磁盘。[ZIP APPNOTE](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) · [gzip](https://www.rfc-editor.org/rfc/rfc1952.html) · [tar](https://man.freebsd.org/cgi/man.cgi?query=tar&sektion=5)

## 图像和音频

| 签名入口 | 试读样本和字段 | 覆盖范围 |
| --- | --- | --- |
| `png` | `split.png` → `ihdr.width` | 块序、CRC-32、非连续 IDAT 区间 |
| `jpeg` | `pixel.jpg` → `frame.width` | 标记、JFIF、Exif 范围、帧、采样、量化表、霍夫曼表、扫描、填充和重启标记 |
| `bmp` | `pixel.bmp` → `dib.height` | 常见 DIB 头、负高度、颜色掩码、调色板、行跨度与像素范围 |
| `gif` | `pixel.gif` → `frame_count` | GIF87a/89a、画布、调色板、控制扩展、图像和子块链 |
| `webp` | `pixel.webp` → `image.width` | RIFF、VP8、VP8L、VP8X、画布与动画帧范围 |
| `wav` | `tone.wav` → `fmt.sample_rate` | RIFF/RIFX、音频格式、扩展字段、PCM 对齐、帧数、INFO 和采样数据范围 |

JPEG 和 GIF 的检查以图像文件为目标。WebP 和 WAVE 共用块头及奇数字节填充规则，使用 `WEBP`、`WAVE` 区分 RIFF 类型。解码后的像素、压缩音频内容、动画渲染和 Exif 内部目录不在本次范围内。[JPEG](https://www.w3.org/Graphics/JPEG/itu-t81.pdf) · [GIF](https://www.w3.org/Graphics/GIF/spec-gif89a.txt) · [BMP](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/ns-wingdi-bitmapinfoheader) · [WebP](https://developers.google.com/speed/webp/docs/riff_container) · [WAVE](https://www.mmsp.ece.mcgill.ca/Documents/AudioFormats/WAVE/WAVE.html)

## 固件和硬件描述

| 签名入口 | 试读样本和字段 | 覆盖范围 |
| --- | --- | --- |
| `uf2` | `firmware.uf2` → `blocks[0].target_address` | 512 字节块、首尾标记、序号、载荷、家族 ID、文件名和扩展标签 |
| `dtb` | `device.dtb` → `tree.children[0].properties[0].text` | FDT v16、v17 兼容布局，保留区、嵌套节点、属性名引用、字节数据和可读字符串预览 |
| `uimage` | `firmware.uimg` → `header.load_address` | U-Boot 旧版镜像头、头部和载荷 CRC-32、多组件及脚本大小表 |

UF2 按文件中的块顺序显示，地址只作元数据。区域摘要保留原值，不进行设备比对或刷写。DTB 始终保留属性原始数据，`text` 为可打印字符串预览，`cell` 为单个 32 位大端单元的数值视图。FIT 可按底层设备树检查，不进行引导策略或签名验证。[UF2](https://github.com/microsoft/uf2) · [设备树二进制布局](https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html) · [U-Boot 镜像头](https://github.com/u-boot/u-boot/blob/master/include/image.h)

## 调整预览与展开

`--param 名称=值` 需搭配 `-f`，可重复传入不同参数，值为十进制或 `0x` 无符号整数。JSON 报告的 `schema.parameters` 记录显式设置。预算仍由 `--max-fields`、`--max-read`、`--max-steps` 等限制。参数只作用于当前内嵌描述。外部 `--schema` 和 KSY 使用自己的声明。

| 入口 | 默认参数 | 效果 |
| --- | --- | --- |
| `pcap`、`pcapng` | `packet_limit=512` 或 `block_limit=512`，`decode_packets=1` | 控制预览记录或块数量。关闭展开后保留容器和报文字节，计数只反映实际处理部分 |
| `ethernet`、`ipv4`、`ipv6`、`udp`、`pcap`、`pcapng` | `decode_dns=1` | 设为 0 时只保留 UDP 载荷 |
| `pe` | `import_limit=128`、`symbol_limit=32` | 限制导入库、每库符号和导出名称的预览数量，查看对应 `*_truncated` 字段 |
| `mach-o` | `symbol_limit=32` | 每个符号表的预览上限 |
| `wasm`、`zip`、`tar` | `entry_limit=512` | 每个受支持的 Wasm 节或每份归档的条目上限 |
| `uf2` | `block_limit=2048` | 块预览上限 |
| `modbus-rtu`、`modbus-tcp` | `direction=0`，请求上下文默认值为 0 | 明确方向和关联请求的已知字段 |
| `elf` | `selection=0`、`index=0` | 默认读取全部表项，可按描述选择表项 |

```sh
prism inspect samples/header64.pe -f pe --param symbol_limit=64
prism inspect samples/dns.pcap -f pcap --param packet_limit=32 --param decode_dns=0
prism validate samples/firmware.uimg
prism get samples/device.dtb 'tree.children[0].properties[0].text'
```
