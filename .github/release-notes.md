v0.2.0 可以直接从命令行启动 dddd-next 并自动导入结果，同时加入几项默认关闭的试验功能：受控原生扫描、第三方资产检索和 OOB 回连。项目数据库结构升级到第 8 版，升级前请先备份数据目录。

## dddd-next 直接启动

`tandemsec scan -p <项目> dddd-next <URL> --bin <dddd 路径>` 会在启动前按 `active_scan` 校验授权范围，运行结束后自动导入结果并清理临时目录。默认是受限模式：只接受 HTTP / HTTPS 网址，只做指纹识别和路径探测，不开启 POC、弱口令、子域扩展和端口扫描。

dddd-next 不随包附带，需要自行从源码构建支持 `-no-fallback-scheme` 的版本，原来的 0.1.53 成品不能用于直接启动。工作台页面目前仍只提供导入；本地 Web API 已可启动、查询和停止扫描任务。

## 试验功能

以下功能默认关闭，只有命令行与本地 Web API 入口，工作台页面暂未提供操作。

- **受控原生模式**（`--dddd-native`）：需要配套的 dddd-next 受控拨号补丁。端口、服务识别等非 HTTP 连接逐个按主机或 IP 校验授权；开启 POC 或弱口令时目标还需要 `exploit` 授权。扫描中新发现的主机不会自动获得授权。SYN 原始发包不可用时直接报错，不会降级为 TCP 连接扫描，也不会显示为“扫描成功、零结果”。Windows 上尚未验证真实 SYN 发包成功。
- **headless 与 code 模板**（`--dddd-headless`、`--dddd-code`）：仅限 Windows x86-64，需要已安装的 Sandboxie-Plus。启动时会请求管理员权限确认，并临时修改沙箱的全局网络过滤设置，可能影响其他正在运行的沙箱，结束后恢复。隔离不可用或清理失败时直接报错，不会改为非隔离运行。
- **第三方资产检索**：支持 FOFA、Hunter、Quake。每一页查询都要先预览、再单独批准，预览五分钟内有效且只能使用一次；API Key 保存在系统凭据存储中。
- **OOB 回连**：配套 Nuclei 可通过 Interactsh 服务做回连检测，注册、每次轮询和注销都需要逐条批准。

第三方检索与 OOB 和 AI 外发共用同一个外发网关，同样遵守外发级别、脱敏与审批记录。这些功能目前只用本地替身服务和配套扫描器验证过，尚未对公网 Interactsh 或商业检索 API 联测。命令写法见 [使用说明](https://github.com/galact-byte/tandemsec/blob/v0.2.0/docs/usage.md)。

## 下载与升级

每个包都含 `tandemsec`（命令行、终端与本地 Web 界面）、`tandemsec-desktop`（桌面窗口）、LICENSE 和 README。

| 平台 | 文件 | 桌面窗口运行条件 |
|---|---|---|
| Windows x86-64 | `tandemsec-v0.2.0-windows-x64.zip` | 需要 Microsoft Edge WebView2 Runtime；若系统未自带请先安装，或使用 `tandemsec web` |
| Linux x86-64 | `tandemsec-v0.2.0-linux-x64.tar.gz` | 需要 WebKitGTK（`libwebkit2gtk-4.1`） |
| macOS Apple Silicon | `tandemsec-v0.2.0-macos-arm64.tar.gz` | 首次运行可能需在系统设置中放行未签名程序 |

命令行程序不需要 Python、Node.js 或 Java。外部扫描器与模型服务仍需自行准备，不随包附带。

从 v0.1.3 升级时，请先关闭程序并备份原有 `tandemsec-data` 目录，再用新包中的两个可执行文件替换旧文件，保留数据目录。若设置过 `--data` 或 `TANDEMSEC_DATA`，继续使用相同路径。新版首次打开项目时会自动把数据库结构升级到第 8 版，升级后的项目无法再用 v0.1.3 打开。需要回退时，关闭程序，换回 v0.1.3 的两个可执行文件，并用升级前备份的数据目录替换当前目录。原有命令参数保持不变。

Linux 和 macOS 的证书安装、真实抓包、终端及桌面显示未实机验证。请只在已获授权的目标上使用。

新手入门教程见 [tandemsec 文档站](https://galact-byte.github.io/tandemsec/)，完整用法见 [使用说明](https://github.com/galact-byte/tandemsec/blob/v0.2.0/docs/usage.md)。
