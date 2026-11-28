# ADR 0012：本地 Web 界面

- 状态：已采纳
- 日期：2026-11-27
- 相关：[设计文档](../design.md) §8、§11.3、§12 M2；ADR 0002、ADR 0003；实现 `crates/tandemsec/src/web.rs`、`crates/tandemsec/web/`，用例 `crates/tandemsec/tests/web.rs`

## 实际问题

M2 要求本地 Web 界面，设计文档规定前端静态资源编译进核心程序、不另装运行时，前端框架以 ADR 确定。浏览器里展示的流量、工具输出和 AI 结果都来自目标或外部，属于不可信数据；本机的其他网页、本机其他用户的进程也能访问 127.0.0.1 上的端口。界面不能成为绕过授权范围与审计的新通道。

## 决定

- `tandemsec web` 在 127.0.0.1 上启动 HTTP 服务（默认端口 8898，`--port 0` 自动选择），打印带访问令牌的链接并调用系统浏览器打开；`--no-open` 只打印。监听地址不是回环地址时拒绝启动。
- 服务端用已在依赖树中的 hyper 1（随 hudsucker 与 tandem-model 引入），只开 `server`、`http1` 特性，单线程运行，不引入 Web 框架。
- 前端不用框架和构建工具：一个 HTML、一个样式表和一个原生 JavaScript 文件，用 `include_str!` 编译进程序。现阶段界面只是对现有项目操作的浏览与确认，框架和打包链带来的依赖、许可审查和构建步骤没有对应收益。将来 Tauri 外壳仍可加载同一套文件。
- 访问控制：
  - 每次启动生成 32 字节随机令牌（ring `SystemRandom`）。打开链接 `/?token=…` 时设置 `HttpOnly; SameSite=Strict` cookie，并重定向到不带令牌的地址；之后所有请求都必须带这个 cookie，比较时不在第一个不同字节处提前返回。
  - `Host` 头必须是 `127.0.0.1`、`localhost` 或 `[::1]` 加本次端口，防止 DNS 重绑定。
  - 写操作只接受 `POST` 和 `application/json` 正文，且 `Origin` 必须与本服务一致。跨站表单发不出 JSON 正文，跨站 fetch 会被 `Origin` 检查拒绝。请求正文上限 64 KiB。
  - 所有响应带严格的 `Content-Security-Policy`（只允许本源脚本与样式，禁止内嵌框架）和 `X-Content-Type-Options: nosniff`。
- API 只调用 CLI 与 TUI 已在用的项目接口，不另起写入路径：
  - 读：项目列表、流量（最多返回 500 条，可按 URL 片段与是否在范围内筛选）、单条流量详情、Observation、Finding 与证据、授权规则、资产、审计日志校验结果。
  - 写：把 Observation 提升为 Finding、驳回 Observation、修改 Finding 状态，均要求填写理由并写入审计日志，操作者记为人工；重放一条流量，走与 `tandemsec replay` 相同的 `active_scan` 授权判定，范围外请求被拦截并记录。
  - 授权规则、外发设置和 Copilot 在界面里只读或不提供，仍通过命令行修改。这些操作会改变授权或外发行为，先在命令行保留明确的输入与确认。
  - 归档项目拒绝写操作，与命令行一致。
- 目标内容以 JSON 字段返回，前端只用 `textContent` 渲染，不拼接 HTML。二进制或已清除的正文只显示大小。

## 不采用的方案

- React、Vue、Svelte 等框架：需要 Node 构建链和大量 npm 依赖，每个都要做许可审查；当前界面规模用不上。
- axum 等 Web 框架：功能够用但要多引入 tower 系列依赖，现有路由只有十几条，直接用 hyper 即可。
- 令牌放在 URL 或自定义请求头里：URL 会进浏览历史；自定义头需要前端自己保管令牌，而 HttpOnly cookie 让页面脚本也读不到令牌。

## 后果

- 新增依赖仅为 tandemsec 对已有 crate 的直接引用（hyper、hyper-util、http-body-util、bytes、ring、serde_json、url），均已在 [第三方许可清单](../third-party-licenses.md) 登记。
- 界面文字目前为英文，与命令行输出一致。
- 只有在浏览器里真实打开才能确认显示效果；自动化用例覆盖访问控制、各接口的数据形状和拒绝分支。
