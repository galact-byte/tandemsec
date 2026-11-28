# ADR 0016：桌面窗口

- 状态：已采纳
- 日期：2026-11-28
- 相关：[设计文档](../design.md) §12 M4；ADR 0012；实现 `crates/tandemsec-desktop/`，用例 `crates/tandemsec-desktop/tests/navigation.rs`

## 实际问题

设计文档要求桌面客户端与本地 Web 界面共用同一套前端，并且不影响核心。桌面窗口不应成为比浏览器版更大的攻击面：页面里显示的流量、工具输出和 AI 结果仍是不可信数据，窗口一旦允许导航到外部页面或调用本地原生接口，目标内容就可能借此越过 Web 界面已有的访问控制。

## 决定

- 新增独立的 `tandemsec-desktop` crate，基于 Tauri 2，生成单独的可执行文件 `tandemsec-desktop`。命令行程序 `tandemsec` 不引入 Tauri 及其 WebView 依赖。
- 窗口不内嵌另一份前端：启动时在 127.0.0.1 的随机空闲端口上启动与 `tandemsec web` 相同的服务（`tandemsec::web::WebServer`，每次生成新的访问令牌），WebView 打开带令牌的链接。访问令牌、`Host` 与 `Origin` 检查、CSP 等全部沿用 ADR 0012，前端文件只有一份。
- 窗口不给页面任何额外能力：
  - 不注册任何 Tauri 命令，不注入全局 Tauri 对象（`withGlobalTauri: false`），页面能做的事与浏览器版相同。
  - 导航只允许停留在本次启动的本地服务同源（协议、主机、端口都相同）；`file:`、`data:`、`javascript:` 等不透明来源一律拒绝。
  - 拒绝打开新窗口。
- 数据目录与命令行一致：`TANDEMSEC_DATA`，否则为程序同目录下的 `tandemsec-data`。WebView 的缓存和 cookie 放在其中的 `webview/` 子目录，不写进用户配置目录，便携拷贝不留残余。
- 数据目录无法打开或服务无法启动时，窗口显示一页错误说明（通过自定义协议提供的静态页面），而不是直接退出，因为双击启动时没有终端可看。
- Windows 版以 GUI 子系统构建，不弹出控制台窗口；与 `tandemsec.exe` 一样静态链接 C 运行库。
- 暂不制作安装包（`bundle.active: false`），Manual build 工作流与命令行程序一起产出可执行文件。

## 不采用的方案

- 通过自定义协议把前端直接交给 WebView、用 Tauri 命令代替 HTTP 接口：需要为每个接口另写一套命令层，访问控制要重新实现一遍，与“不另起写入路径”的要求冲突。
- 把 Tauri 并入 `tandemsec` 主程序：命令行用户也要承担 WebView 依赖（Linux 上需要 WebKitGTK 运行库），无界面的服务器环境可能因此无法运行。
- Electron 等方案：需要 Node 运行时和大量 npm 依赖，与 ADR 0012 拒绝前端构建链的理由相同。

## 后果

- 新增依赖 tauri、tauri-build 及其传递依赖，已在 [第三方许可清单](../third-party-licenses.md) 登记；WebView 本身由操作系统提供。
- Linux 构建需要 `libwebkit2gtk-4.1-dev`，CI 与 Manual build 已安装；运行需要对应的 WebKitGTK 运行库。
- Windows 依赖系统的 WebView2 Runtime（Windows 10/11 通常已自带）。
- 自动化用例覆盖导航判定与 WebView 数据目录位置；窗口显示效果只能在实机上确认，macOS 与 Linux 目前只有 CI 构建结果，未实机验证。
