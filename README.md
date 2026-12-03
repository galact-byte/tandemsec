<div align="center">

<img src="docs/images/logo.png" alt="tandemsec logo" width="80">

# tandemsec

**本地运行的人机协同安全测试工作台**

按授权范围抓包与重放，汇集扫描器与代码审计线索，人工确认漏洞，用自己的 Word 模板生成报告。<br>
AI 可以协助分析和提出请求，授权判定与外发控制始终由本地程序执行。

[![CI](https://github.com/galact-byte/tandemsec/actions/workflows/ci.yml/badge.svg)](https://github.com/galact-byte/tandemsec/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/galact-byte/tandemsec?label=release)](https://github.com/galact-byte/tandemsec/releases) [![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) ![平台](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-informational) ![Rust](https://img.shields.io/badge/rust-1.89%2B-orange)

**[下载 v0.2.1](https://github.com/galact-byte/tandemsec/releases/tag/v0.2.1)** · [快速上手](#快速上手) · [使用说明](docs/usage.md) · [报告模板写法](docs/report-template.md)

<p><img src="docs/images/workbench.png" alt="工作台：待处理线索、详情、风险分布与当前授权规则" width="900"></p>
<p><sub>在同一页查看线索、流量与漏洞详情；侧栏可折叠，支持浅色和深色主题。</sub></p>

</div>

---

## 它解决什么问题

手工安全测试的材料往往散在代理工具、扫描器输出、截图文件夹和报告草稿里，交付前要花大量时间对账；引入 AI 后又多了一层顾虑——目标源码、主机名和密钥会不会被发出去，模型会不会擅自探测授权范围之外的目标。

tandemsec 把整条链路放进同一个本地项目目录里：

- **授权范围先行**：每个项目先定义允许与拒绝的主机、域名、网段、URL 前缀。代理、重放、扫描器启动和 AI 提议的请求都走同一套本地判定，默认拒绝，拒绝优先。
- **线索与漏洞分层**：抓包、工具导入、代码扫描和 AI 分析只产生「观察结果」；只有人工能将其提升为「发现」，人工修改过的字段不会被后续导入或重扫覆盖。
- **AI 是副驾驶**：模型可以分析流量与源码、提出下一步请求，但请求只落为待确认提议，人工批准后仍重新过本地授权判定。
- **外发有闸门**：发往外部模型的内容先做可逆脱敏与预览，按级别需人工审批，受字节上限与费用预算约束；严格级别下项目数据不离开本机。
- **复用自有报告模板**：在现有 Word 模板中写入占位符即可生成报告，也支持先由模型从旧报告学习草稿，人工确认转正后再出报。
- **操作留痕可校验**：所有状态变更、审批与外发写入带哈希链的审计日志，事后可校验完整性。

项目数据保存在本机，不提供账号、云端同步或遥测。是否向外部模型发送分析材料，由项目的外发设置控制。

## 界面一览

<table>
  <tr>
    <th width="50%">HTTP 流量与原始报文</th>
    <th width="50%">代码扫描与源码定位</th>
  </tr>
  <tr>
    <td><img src="docs/images/traffic.png" alt="HTTP 流量历史与 Raw Request/Response 报文检视器（深色主题与折叠侧栏）"></td>
    <td><img src="docs/images/code-scan.png" alt="Opengrep 扫描结果与源码位置、严重程度筛选"></td>
  </tr>
  <tr>
    <th>漏洞整理与证据</th>
    <th>用 Word 模板生成的报告</th>
  </tr>
  <tr>
    <td><img src="docs/images/findings.png" alt="漏洞详情：分类、修复建议与关联流量证据"></td>
    <td><img src="docs/images/report.png" alt="由示例模板生成的报告首页"></td>
  </tr>
</table>

终端界面（直接运行 `tandemsec`）、本地 Web 界面（`tandemsec web`）与桌面窗口（`tandemsec-desktop`）共用同一份项目数据；授权规则、外发设置和 Copilot 会话也可直接在 Web 或桌面工作台操作。以上工作台截图来自 v0.1.1，目标为本机演示靶场；新版增加了项目管理和更多操作入口。

## 功能概览

| 方向 | 已实现能力 |
|---|---|
| 黑盒代理 | HTTPS 拦截代理（本地根证书）、URL 与范围筛选、Raw HTTP 报文查看、一键复制与重放、HAR 导入 |
| 扫描器集成 | 直接启动 nuclei、httpx、afrog、nmap、naabu、masscan、subfinder、kscan、fscan、dddd-next，启动前校验授权范围；自动导入扫描结果，也可导入已有结果，按资产与漏洞类别归并 |
| 白盒审计 | 代码只读快照、Opengrep 扫描与 SARIF 导入、Gitleaks 密钥识别、Java / Python / JavaScript 结构提取，结果关联到文件与行号 |
| 漏洞与报告 | 观察结果 → 发现流转、证据关联（流量、截图、代码片段）、人工锁定字段、DOCX 模板渲染与旧报告模板学习 |
| AI 与外发控制 | 支持 Ollama、OpenAI 兼容、Anthropic 三种协议；可逆脱敏、预览审批、字节与预算上限、API Key 存系统凭据存储 |
| 项目治理 | 哈希链审计日志校验、存储占用提醒、项目归档与一键清除流量正文 |

dddd-next 不随包附带，需自行从源码构建支持 `-no-fallback-scheme` 的版本；工作台「观察结果 → 运行扫描」和命令行均可启动默认的 HTTP 指纹与路径探测。受控原生模式、第三方资产检索与 OOB 回连属于试验功能，只有命令行与本地 Web API 入口，运行条件和扫描选项见 [使用说明](docs/usage.md)。

## 下载

当前版本为 [v0.2.1](https://github.com/galact-byte/tandemsec/releases/tag/v0.2.1)。下载后解压即可使用，每个包都包含命令行程序 `tandemsec`、桌面窗口 `tandemsec-desktop`、LICENSE 和 README。

| 平台 | 下载 | 桌面窗口运行条件 |
|---|---|---|
| Windows x86-64 | [ZIP](https://github.com/galact-byte/tandemsec/releases/download/v0.2.1/tandemsec-v0.2.1-windows-x64.zip) | 需要 Microsoft Edge WebView2 Runtime，若系统未自带请先安装；也可改用本地 Web 界面 |
| Linux x86-64 | [tar.gz](https://github.com/galact-byte/tandemsec/releases/download/v0.2.1/tandemsec-v0.2.1-linux-x64.tar.gz) | 需要 WebKitGTK（`libwebkit2gtk-4.1`） |
| macOS Apple Silicon | [tar.gz](https://github.com/galact-byte/tandemsec/releases/download/v0.2.1/tandemsec-v0.2.1-macos-arm64.tar.gz) | 首次运行可能需在系统设置中放行未签名程序 |

命令行程序不依赖 Python、Node.js 或 Java。Windows 版经过实机验证；Linux 和 macOS 版目前只有 CI 编译与自动化测试结果，证书安装、真实抓包、终端与桌面窗口显示未实机验证。

白盒扫描需另行准备 [Opengrep](https://github.com/opengrep/opengrep) 和 [Gitleaks](https://github.com/gitleaks/gitleaks)；nuclei、nmap 等外部扫描器也不随包附带，可通过命令行的 `--bin` 指定路径。

**从 v0.2.0 升级**：关闭程序并备份数据目录，用新包中的两个可执行文件替换旧文件即可，保留原有数据目录。本次没有新增数据库迁移。

**从 v0.1.3 升级**：先关闭运行中的程序，备份原有 `tandemsec-data` 目录，再用新包中的两个可执行文件替换旧文件，不要删除数据目录。若使用了 `--data` 或 `TANDEMSEC_DATA`，升级后继续指向原目录。新版首次打开项目时会自动把数据库结构升级到第 8 版，升级后的项目无法再用 v0.1.3 打开；需要回退时，关闭程序，换回 v0.1.3 的两个可执行文件，并用升级前备份的数据目录替换当前目录。

## 快速上手

在解压目录打开终端运行以下命令。Windows PowerShell 下请将 `tandemsec` 写作 `./tandemsec.exe`。示例域名仅作说明，请换成已获授权的目标。

桌面和 Web 工作台已支持完整本地闭环：可通过顶栏项目切换器或侧栏“项目”页搜索、筛选、切换与归档历史项目，随时新建项目，并在界面内直接配置授权范围、启停本机 `127.0.0.1` 抓包代理、导入白盒源码快照与扫描、分诊编辑发现、导出 HTML/Word 报告，以及经脱敏预览确认后使用 Copilot 与外发网关设置。也可以全部使用命令行创建并配置：

```sh
tandemsec project new demo
tandemsec rule add -p demo allow domain example.com
tandemsec rule add -p demo deny url_prefix https://example.com/admin
```

打开桌面程序 `tandemsec-desktop`，或运行以下命令，使用终端中显示的本机网址打开 Web 工作台。工作台运行期间请保留这个终端：

```sh
tandemsec web
```

在工作台里选择项目，可以导入工具结果、查看流量和源码位置，将观察结果转为发现，也可以直接管理授权规则、外发设置和 AI 会话。

需要抓包时，可在工作台“流量”页启动本机代理，或**另开一个终端**执行以下命令。将测试浏览器的代理设为 `127.0.0.1:8899`。HTTPS 抓包需先下载 CA 证书并手动配置证书信任，也可按 `tandemsec ca` 的提示操作：

```sh
tandemsec proxy -p demo
```

确认漏洞和状态后，用自己的模板生成报告：

```sh
tandemsec report -p demo --template 模板.docx --out 报告.docx
```

报告仅纳入已确认、已修复和待复测的发现，误报等历史记录仍可在工作台查看。扫描器启动、代码扫描和报告占位符的完整用法见 [使用说明](docs/usage.md) 与 [报告模板写法](docs/report-template.md)。

完整命令参数、AI 与外发配置见 [使用说明](docs/usage.md)。项目数据默认存在程序同目录的 `tandemsec-data`，可用 `--data` 或环境变量 `TANDEMSEC_DATA` 指定。

## 安全边界

tandemsec 会主动发包，也可能把分析材料交给外部模型，因此以下约束写死在实现里，不是可关闭的配置项：

- 所有主动请求（重放、扫描器、AI 提议）和所有外发都只能经过授权判定与外发网关，没有绕过路径。
- 目标响应、源码与工具输出一律视为不可信数据交给模型；模型输出不能改变授权、外发级别、预算或审批结果。
- 本地 API 与 Web 界面仅监听 `127.0.0.1`，校验每次启动随机生成的访问令牌、`Host` 与 `Origin`，并启用严格 CSP（`default-src 'self'`）。
- 外部模型服务强制使用 `https`；API Key 仅从标准输入读取，存入 Windows 凭据管理器、macOS 钥匙串或 Linux Secret Service，不退回明文保存。
- 白盒审计中源码默认不出本机；外发时按函数粒度最小化上下文，详见 [白盒数据保护](docs/whitebox-data-protection.md)。

请仅在已获得明确授权的目标上使用。

## 开发状态

项目仍处于早期开发阶段，命令与数据格式可能调整；数据库按版本自动迁移，升级前请备份数据。

设计目标与路线见 [设计文档](docs/design.md)，重要技术决策见 [架构决策记录](docs/adr)。

## 从源码构建

需要 Rust 1.89 或更高版本。

```sh
cargo build --release -p tandemsec
cargo build --release -p tandemsec-desktop   # 桌面窗口；Linux 需先装 libwebkit2gtk-4.1-dev
cargo test --workspace --locked
```

提交前检查：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`。前端回归测试使用 Node.js 22 或更高版本运行 `node --test crates/tandemsec/web/app.test.mjs`；最终用户不需要 Node.js。

| 目录 | 职责 |
|---|---|
| `crates/tandemsec` | 命令行、终端界面与本地 Web 界面 |
| `crates/tandemsec-desktop` | 桌面窗口（Tauri，复用同一套本地 Web 界面） |
| `crates/tandem-project` | 项目数据、授权判定、导入、代码快照、审计日志 |
| `crates/tandem-proxy` | HTTPS 拦截代理与重放 |
| `crates/tandem-model` | 模型客户端（仅发送外发网关放行的内容） |
| `crates/tandem-agent` | Copilot 会话的上下文组装与回复解析 |
| `crates/tandem-report` / `crates/tandem-docx` | 报告数据与 DOCX 模板渲染 |
| `docs/adr` | 架构决策记录 |

第三方依赖与许可见 [docs/third-party-licenses.md](docs/third-party-licenses.md)。

## 许可

[Apache License 2.0](LICENSE)。
