# 依赖与维护

`prism-core` 没有外部依赖。`prism-formats` 的目标端只链接 `prism-layout` 和 `prism-core`。编译机通过 `prism-schema`、`toml` 和 `serde` 处理清单与描述，这些构建依赖不会因此进入无堆固件。下表基于当前 [Cargo.lock](../Cargo.lock)，完整清单见 [dependencies.tsv](dependencies.tsv)。清单覆盖所有平台和测试依赖，特定构建的实际依赖可以用 `cargo tree -p prism-cli -e normal` 查看。

| 直接依赖 | 锁定版本 | 清单中的许可 | 用途与维护关注点 |
| --- | --- | --- | --- |
| [clap](https://github.com/clap-rs/clap) | 4.6.10 | MIT 或 Apache-2.0 | 参数、帮助和冲突校验，升级时回归帮助、参数错误与退出码 |
| [ratatui](https://github.com/ratatui/ratatui) | 0.30.2 | MIT | 可选 TUI 布局与绘制，0.x 升级检查 API、字符宽度及最小 Rust 版本 |
| [crossterm](https://github.com/crossterm-rs/crossterm) | 0.29.0 | MIT | 可选终端事件、原始模式、屏幕恢复，需多平台验证 |
| [toml](https://github.com/toml-rs/toml) | 0.9.12+spec-1.1.0 | MIT 或 Apache-2.0 | 构建期校验描述清单，禁用写出和默认特性。升级要复验未知键、重复别名和数据裁剪 |
| [serde](https://github.com/serde-rs/serde) | 1.0.230 | MIT 或 Apache-2.0 | 报告、字段、描述清单的序列化，稳定接口由 Prism 自己定义 |
| [serde_json](https://github.com/serde-rs/json) | 1.0.157 | MIT 或 Apache-2.0 | 机器输出和带转义的字符串词法值解码。布局声明结构、范围和原始数字 |
| [yaml-rust2](https://github.com/Ethiraric/yaml-rust2) | 0.13.2 | MIT 或 Apache-2.0 | KSY 事件和行列位置，关闭默认特性。对 YAML 解析边界保持独立模糊测试 |
| [flate2](https://github.com/rust-lang/flate2-rs) | 1.1.11 | MIT 或 Apache-2.0 | KSY 的 zlib 处理，更新时复验截断、尾随数据、解压上限 |
| [sha2](https://github.com/RustCrypto/hashes) | 0.10.9 | MIT 或 Apache-2.0 | 描述及依赖集合指纹，升级后比较锁定清单和兼容投影 |
| [proptest](https://github.com/proptest-rs/proptest) | 1.12.0 | MIT 或 Apache-2.0 | 仅测试依赖，复现失败输入并保留最小回归样本 |

## 发布前检查

- 运行 `python3 tools/dependencies.py --check` 核对锁文件与清单。`--notices target/THIRD_PARTY.txt` 可从本机 Cargo 缓存汇集版权与许可证文件。部分目标专用包没有独立许可文本，脚本为 WinAPI 导入库保留共同项目文本，为 r-efi 保留作者与上游说明。发布时还需核对实际链接的工具链、系统运行库及随附材料。
- 依赖变更时检查仓库归档或迁移、最近发布、未解决的维护通告、最低 Rust 版本、特性树与新增许可。`cargo audit` 检查锁文件对应的公告。扫描通过只反映当次数据库内容。清单中包含有多种许可选择或附加 Unicode 条款的间接依赖。
- 本仓库的源代码使用 [MIT](../LICENSE)。外部格式描述遵循 [各自元数据](../formats/ksy/README.md)。`fuzz` 有独立锁文件并使用开发工具 `libfuzzer-sys`。Python、PyYAML、cargo-fuzz 与 cargo-audit 仅用于开发或复验，运行 CLI 不需要它们。
