<div align="center">

<img src="docs/images/logo.png" alt="" width="84">

# tandemsec

**本地运行的人机协同安全测试工作台**

按授权范围抓包和重放，导入扫描与代码审计结果，人工确认漏洞，填进你自己的 Word 报告模板。<br>
AI 可以帮忙，但每一次外发、每一个请求都要经过你。

[![CI](https://github.com/galact-byte/tandemsec/actions/workflows/ci.yml/badge.svg)](https://github.com/galact-byte/tandemsec/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/galact-byte/tandemsec?include_prereleases&label=release)](https://github.com/galact-byte/tandemsec/releases) [![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) ![平台](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-informational) ![Rust](https://img.shields.io/badge/rust-1.89%2B-orange) ![状态](https://img.shields.io/badge/status-开发中-yellow)

[使用说明](docs/usage.md) · [设计文档](docs/design.md) · [架构决策](docs/adr) · [报告模板写法](docs/report-template.md)

<img src="docs/images/traffic.png" alt="Web 界面：按授权范围标记的流量列表" width="860">

</div>

## 它解决什么问题

手工安全测试的材料往往散在代理工具、扫描器输出、截图文件夹和报告草稿里，交付前要花大量时间对账。把 AI 拉进来又多一层顾虑：目标的源码、主机名和密钥会不会被发出去，模型会不会自己去打范围外的目标。

tandemsec 把这些放进同一个本地项目里：

- **授权范围先行**：每个项目先写允许和禁止的主机、域名、网段、URL 前缀。代理、重放和 AI 提议的请求都按同一套规则判定，默认拒绝，禁止优先。
- **原始结果和漏洞分开**：抓包、工具导入、代码扫描和 AI 分析只产生「原始结果」；只有人能把它提升为漏洞，人改过的字段不会被后续导入覆盖。
- **AI 是副驾驶**：模型可以分析流量和代码、提出下一步请求，但请求只记为待确认的提议，批准后仍重新做授权判定。
- **外发有闸门**：发给外部模型的内容先脱敏、可预览，按级别需要人工批准，有字节上限和费用预算；严格级别下项目数据不离开本机。
- **报告用你自己的模板**：在现有 Word 模板里写占位符即可出报告，也可以让模型把一份旧报告改成模板，人工确认后再用。
- **留痕可校验**：所有写操作进入哈希链审计日志，事后能检查是否被改动。

数据只存在本机，不做账号、云同步或遥测。

## 界面

<table>
  <tr>
    <th width="33%">漏洞与证据</th>
    <th width="33%">代码扫描结果</th>
    <th width="33%">用 Word 模板生成的报告</th>
  </tr>
  <tr>
    <td><img src="docs/images/findings.png" alt="漏洞详情：分类、修复建议与关联流量证据"></td>
    <td><img src="docs/images/code-scan.png" alt="Opengrep 扫描结果关联到源码行"></td>
    <td><img src="docs/images/report.png" alt="由示例模板生成的报告首页"></td>
  </tr>
</table>

终端界面（不带参数运行 `tandemsec`）和本地 Web 界面（`tandemsec web`）使用同一份项目数据；授权规则、外发设置和 Copilot 目前用命令行操作。截图中的目标是本机演示站点。

## 功能

| 方向 | 已实现 |
|---|---|
| 黑盒 | HTTPS 拦截代理（本地根证书）、历史搜索与过滤、按范围标记或拦截、重放、HAR 导入 |
| 工具启动与导入 | 由程序直接启动 nuclei、httpx、afrog、nmap、naabu、masscan、subfinder、kscan、fscan（启动前过授权判定，HTTP 工具经代理拦截范围外请求），也可导入它们与 dddd-next 的结果；同一资产、同一漏洞类别的结果归并到已有漏洞 |
| 白盒 | 代码只读快照、Opengrep 扫描与 SARIF 导入、Gitleaks 密钥识别、Java / Python / JavaScript 结构提取，结果关联到文件与行号 |
| 漏洞整理 | 原始结果 → 漏洞、证据（流量、截图、代码位置）、状态流转与理由、人工锁定字段 |
| 报告 | DOCX 模板填充（占位符、表格行循环、条件段落、截图）；从旧报告学习模板 |
| AI | Ollama、OpenAI 兼容、Anthropic 三种接口；Copilot 会话（提议请求、分析流量与源码，人工批准后执行） |
| 外发控制 | 可逆脱敏、预览、人工审批、字节上限、按模型计费与预算；API Key 存系统凭据存储 |
| 项目管理 | 审计日志校验、存储占用提醒、归档与清除流量正文 |

## 下载

从 [Releases](https://github.com/galact-byte/tandemsec/releases) 下载对应平台的压缩包，每个内含 `tandemsec` 与 `tandemsec-desktop` 两个可执行文件，以及 LICENSE 和 README：

- Windows（x86-64）：`tandemsec-<版本>-windows-x64.zip`
- Linux（x86-64）：`tandemsec-<版本>-linux-x64.tar.gz`，桌面窗口运行时需系统已装 WebKitGTK（`libwebkit2gtk-4.1`）
- macOS（Apple Silicon）：`tandemsec-<版本>-macos-arm64.tar.gz`，首次运行可能需在系统设置里放行未签名程序

当前为预览版本 `v0.1.0`。

程序无需安装运行时。Windows 版经过实机验证；Linux 和 macOS 版只经过 CI 编译与自动化测试，证书安装、真实抓包、终端与桌面窗口显示未实机验证。白盒扫描需要自行安装 [Opengrep](https://github.com/opengrep/opengrep) 和 [Gitleaks](https://github.com/gitleaks/gitleaks)；直接启动的扫描器（nuclei、nmap 等）也需自行安装，用 `--bin` 指定路径。

## 快速上手

```sh
# 1. 建项目，写授权范围
tandemsec project new demo
tandemsec rule add -p demo allow domain example.com
tandemsec rule add -p demo deny url_prefix https://example.com/admin

# 2. 抓包：浏览器代理设为 127.0.0.1:8899，HTTPS 需先按 `tandemsec ca` 的提示信任根证书
tandemsec proxy -p demo

# 3. 直接跑扫描器（结果自动入库），或导入已有结果、扫描代码
tandemsec scan -p demo nuclei https://example.com/ --bin D:/CTF/nuclei.exe
tandemsec import -p demo nuclei nuclei.jsonl
tandemsec repo import -p demo ./shop-src
tandemsec repo scan -p demo --config ./rules <仓库编号>

# 4. 在 Web 界面里浏览结果、把原始结果提升为漏洞
tandemsec web
tandemsec finding set -p demo <漏洞编号> remediation "对输出做 HTML 编码"

# 5. 出报告
tandemsec report -p demo --template 模板.docx --out 报告.docx
```

每一步的参数、AI 与外发设置见 [使用说明](docs/usage.md)。数据默认存在程序同目录的 `tandemsec-data`，可用 `--data` 或环境变量 `TANDEMSEC_DATA` 指定。

## 安全边界

这是一个会主动发包、也会把数据交给模型的工具，所以下面几条是硬约束，不是配置项：

- 所有主动请求（重放、AI 提议）和所有外发都只能经过授权判定与外发网关，没有绕过路径。
- 目标的响应、源码和工具输出一律作为不可信数据交给模型；模型输出不能改变授权、外发级别、预算或审批结果。
- 本地 API 和 Web 界面只监听 127.0.0.1，并校验每次启动随机生成的访问令牌。
- 外部服务必须使用 https；API Key 只从标准输入读取，存进 Windows 凭据管理器、macOS 钥匙串或 Linux Secret Service，不会退回明文保存。
- 白盒审计中源码默认不出本机；外发时按函数粒度最小化上下文，见 [白盒数据保护](docs/whitebox-data-protection.md)。

请只在获得授权的目标上使用。

## 开发状态

`tandemsec` 是暂定名，项目处于开发版本阶段，命令和数据格式仍可能变化（数据库按版本自动迁移）。

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M1 人工工作台 | 项目与授权、代理、工具导入、漏洞整理、报告、审计日志、终端界面 | 已完成，Windows 实机验收 |
| M2 Copilot 与外发网关 | 模型接入、Agent 循环、脱敏与审批、费用预算、Web 界面、报告模板学习 | 已完成，Windows 实机验收 |
| M3 白盒审计 | 代码快照、Opengrep / SARIF、结构提取、密钥识别、代码上下文外发 | 已完成，OWASP Benchmark 验收 |
| M4 受控自动化与桌面端 | 任务目标、预算、停止条件、人工接管与紧急停止；Tauri 桌面窗口复用同一套 Web 界面 | 已完成，本地靶场验收 |

设计目标、架构与路线见[设计文档](docs/design.md)，具体决策见[架构决策记录](docs/adr)。

## 从源码构建

需要 Rust 1.89 或更高版本。

```sh
cargo build --release -p tandemsec
cargo build --release -p tandemsec-desktop   # 桌面窗口；Linux 需先装 libwebkit2gtk-4.1-dev
cargo test --workspace --locked
```

提交前检查：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`。

| 目录 | 内容 |
|---|---|
| `crates/tandemsec` | 命令行、终端界面与本地 Web 界面 |
| `crates/tandemsec-desktop` | 桌面窗口（Tauri，显示同一套 Web 界面） |
| `crates/tandem-project` | 项目数据、授权判定、导入、代码快照、审计日志 |
| `crates/tandem-proxy` | HTTPS 代理与重放 |
| `crates/tandem-model` | 模型客户端（只发送外发网关放行的内容） |
| `crates/tandem-agent` | Copilot 会话的上下文组装与回复解析 |
| `crates/tandem-report` / `crates/tandem-docx` | 报告数据与 DOCX 模板渲染 |
| `docs/adr` | 架构决策记录 |

第三方依赖及许可见 [docs/third-party-licenses.md](docs/third-party-licenses.md)。

## 许可

[Apache License 2.0](LICENSE)。
