# Releases · 下载与发布

[Download Prism](https://github.com/chang196700/prism/releases/latest) · [Release builds](https://github.com/chang196700/prism/actions/workflows/release.yml)

Choose `macos-universal` for Apple Silicon or Intel, `windows-x86_64` for 64-bit Windows, or `linux-x86_64` / `linux-arm64` for static Linux binaries. The archive ending in `-src.tar.gz` includes the source, layouts, tests and SDKs. All four executables include the CLI, TUI and the default layouts.

macOS 选择通用包，Windows 选择 x86-64 ZIP，Linux 按机器架构选择静态 musl 包。macOS 使用临时签名，未做 Apple 公证。Windows 程序没有 Authenticode 签名。

## Verify a download · 验证下载

Run these commands with a recent GitHub CLI. Replace the tag and file with your actual download. The first command verifies GitHub's release attestation. The second also checks your local file against that attestation.

```sh
gh release verify v0.4.0 --repo chang196700/prism
gh release verify-asset v0.4.0 prism-0.4.0-macos-universal.tar.gz --repo chang196700/prism
```

使用新版 GitHub CLI 验证发布证明及本地文件。也可以将下载文件的 SHA-256 与同一版本的 `SHA256SUMS` 对照。Linux 可用 `sha256sum 文件名`，macOS 可用 `shasum -a 256 文件名`，Windows PowerShell 可用 `Get-FileHash 文件名 -Algorithm SHA256`。清单只覆盖五个具名归档。GitHub 自动附带的两个源码快照不在其中。

[GitHub 不可变发布](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)保护已发布标签对应的提交及附件。标题和说明仍可编辑。修复程序或替换附件需要发布新版本。

## Maintainers · 维护者

### 试跑

[发布工作流](../.github/workflows/release.yml)的手动入口仅构建和检查。在 GitHub Actions 选择 **Prism release → Run workflow**，或在仓库根目录运行以下命令。即使选择了标签，手动试跑也不会创建或发布 Release。

```sh
gh workflow run release.yml --ref main
```

工作流使用四台 GitHub 托管的构建机。每台独立验证打包程序可单文件运行。在汇总作业中从同一提交生成源码包，组装四个二进制包，检查五份归档和 SHA-256 清单。可从运行页面下载 `prism-vX.Y.Z` 工件。试跑包不作为正式发布附件。

### 正式发布

1. 更新工作区、锁文件、样本和文档，撰写 `docs/releases/vX.Y.Z.md`。将修改合入 `main`，核对[常规检查](../.github/workflows/ci.yml)和试跑结果。当前发布稳定版，`X.Y.Z` 必须与 `Cargo.toml` 完全一致。
2. 在 **Settings → General → Releases** 中保持不可变发布开启。使用有该仓库管理权限的 GitHub CLI 登录。普通 `GITHUB_TOKEN` 无法读取仅管理员可见的[不可变发布设置](https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository)。无需向 Actions 提供个人令牌。
3. 在同步的 `main` 上使用 Python 3.11 或以上版本执行以下命令。示例中的 `v0.4.0` 仅用于首次发布，以后换成未使用过的新版本号。先检查仓库设置，再创建并推送标签。

```sh
python3 tools/release.py preflight
git tag -a v0.4.0 -m "Prism 0.4.0"
git push origin refs/tags/v0.4.0
```

`preflight` 读取服务器当前设置，确认本地提交等于远端 `main`，将结果记录为该提交和版本的 GitHub 状态。工作流有权限时直接读取设置。若 GitHub 明确拒绝默认令牌的管理访问，则核对状态、记录人的管理权限和 24 小时有效期。该记录反映检查时的设置，请保持设置开启直到发布完成。

推送 `v*` 标签后，工作流检查标签指向和版本，重新运行测试及各平台构建。仅发布作业拥有 `contents: write` 权限。发布脚本将文件上传到草稿，逐项核对服务器返回的文件名、大小及 SHA-256，再次核对标签和预检结果，最后发布并验证 `immutable=true` 及 GitHub 发布证明。

### 失败处理

- 如果作业因网络或资源问题中断，可在同一运行中重试失败的作业。未完成的机器人草稿只允许补齐缺少的文件。已有文件不匹配时停止，不覆盖。先检查差异和草稿归属。
- 如果预检过期且提交仍在 `main` 顶端，可重做预检并重试。主分支已前进时先确认发布版本和提交，避免误发。
- 如果发布成功但证明暂时不可用，使用上方 `gh release verify` 单独复验。不要移动已发布的标签，也不要删除重建同名 Release。
- 发布检查自身可用 `python3 tools/test_release.py` 离线测试。它不会访问 GitHub 或改动真实发布。
