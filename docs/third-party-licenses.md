# 第三方许可证记录

新依赖在此登记名称、版本、许可与用途。许可信息取自 crates.io 包内 `Cargo.toml` 的 `license` 字段（2026-11-26 核对，以 `Cargo.lock` 锁定版本为准）。

## 直接依赖

| 依赖 | 版本 | 许可 | 使用方 | 用途 |
|---|---|---|---|---|
| quick-xml | 0.42.0 | MIT | tandem-docx、tandem-project | 解析与写出 DOCX 中的 XML 部件；解析 nmap XML 结果 |
| zip | 9.8.2 | MIT | tandem-docx | 读写 DOCX（zip 容器） |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | 全部 | 错误类型 |
| serde_json / serde（tandemsec 使用 derive） | 1.0.154 / 1.0.229 | MIT OR Apache-2.0 | tandem-docx、tandem-project、tandem-report、tandem-model、tandem-proxy、tandemsec、tandem-isolation | 渲染数据、报告数据、流量头部与审计日志记录的 JSON 序列化；模型与第三方 HTTP 协议请求及响应；隔离监督请求与状态 |
| hudsucker | 0.25.0 | MIT OR Apache-2.0 | tandem-proxy | 拦截代理（CONNECT、TLS 终止、HTTP/1.1 与 HTTP/2） |
| hyper-rustls | 0.27.10 | Apache-2.0 OR ISC OR MIT | tandem-proxy、tandem-model | 代理到上游服务器、模型客户端到模型服务的 TLS 连接 |
| hyper / hyper-util（`client-legacy` 特性） | 1.13.0 / 0.1.21 | MIT | tandem-model | 模型客户端的 HTTP/1.1 与 HTTP/2 请求（tandem-proxy 经 hudsucker 已引入同版本） |
| rustls（`aws_lc_rs` 后端） | 0.23.46 | Apache-2.0 OR ISC OR MIT | tandem-model | 模型客户端的 TLS 配置（tandem-proxy 经 hudsucker 已引入同版本） |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 | tandem-proxy、tandem-model | 校验上游与模型服务证书用的 Mozilla 根证书 |
| tokio | 1.54.1 | MIT | tandem-proxy、tandem-model、tandemsec | 异步运行时；tandemsec 用 `signal` 特性在 Ctrl+C 时停止代理 |
| http-body / http-body-util / bytes | 1.1.0 / 0.1.5 / 1.12.2 | MIT | tandem-proxy、tandem-model | 在转发时复制请求/响应体；读取模型响应 |
| rusqlite（`bundled` 特性）/ libsqlite3-sys | 0.43.0 / 0.40.0 | MIT | tandem-project | 项目数据库；SQLite 源码随 libsqlite3-sys 编译进程序 |
| uuid（`v7` 特性） | 1.26.1 | Apache-2.0 OR MIT | tandem-project、tandem-isolation | 项目、规则、资产等对象的主键；任务专用沙箱身份 |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | tandem-isolation（仅 Windows） | Windows 驱动 ABI、注册表、进程句柄和提权接口；链接 Windows 系统库，不加载 Sandboxie DLL |
| url | 2.5.9 | MIT OR Apache-2.0 | tandem-project、tandem-model、tandem-proxy、tandemsec | 授权判定前解析并规范化目标 URL 与主机；校验外发服务端点；拼接模型接口地址与批准后的第三方查询凭据 |
| regex（启用默认特性） | 1.13.2 | MIT OR Apache-2.0 | tandem-project | 外发网关脱敏：识别密钥、邮箱、IP 与主机名 |
| sha2（关闭默认特性） | 0.11.2 | MIT OR Apache-2.0 | tandem-project | 流量正文、证据按 SHA-256 内容寻址存储；审计日志哈希链 |
| time（仅 std、parsing；tandemsec 另开 local-offset） | 0.3.45 | MIT OR Apache-2.0 | tandem-project、tandemsec | 解析 HAR 中的 RFC 3339 时间戳；按本地时区显示流量时间 |
| base64 | 0.22.1 | MIT OR Apache-2.0 | tandem-project、tandem-report、tandemsec | 解码 HAR 响应正文；HTML 报告内嵌截图；第三方查询编码、Interactsh 公钥及有界响应传输 |
| ring（默认特性） | 0.17.14 | Apache-2.0 AND ISC | tandem-project | 脱敏映射原值加密（ChaCha20-Poly1305）、查找键与密钥校验值（HMAC-SHA256）、生成项目数据密钥（系统随机数）；本来就经 rcgen 编译进程序，不新增加密后端，见 ADR 0009 |
| clap（`derive` 特性） | 4.6.10 | MIT OR Apache-2.0 | tandemsec | 命令行子命令与参数解析 |
| ratatui（经默认特性引入 crossterm 0.29.0） | 0.30.2 | MIT | tandemsec | 终端界面（TUI）绘制与键盘事件 |
| keyring（`v1` 默认特性；经它引入 keyring-core 1.1.0 与各平台存储） | 4.2.0 | MIT OR Apache-2.0 | tandemsec | 把模型服务的 API Key 存进系统凭据存储：Windows 凭据管理器（windows-native-keyring-store 1.1.0）、macOS 钥匙串（apple-native-keyring-store 1.0.3）、Linux Secret Service（zbus-secret-service-keyring-store 1.0.1，纯 Rust 的 zbus 5.19.0，不链接 libdbus） |
| tree-sitter（经它引入 tree-sitter-language 0.1.7、streaming-iterator 0.1.9；构建期用 cc 编译 C 运行时）/ tree-sitter-java / tree-sitter-python / tree-sitter-javascript | 0.26.13 / 0.23.5 / 0.25.0 / 0.25.0 | MIT（streaming-iterator 为 MIT OR Apache-2.0） | tandem-project | 白盒代码结构提取：列出类与函数、按行定位所在函数取片段；语法的 C 代码在构建时编译进程序，见 ADR 0014 |
| md-5（关闭默认特性） | 0.11.0 | MIT OR Apache-2.0 | tandem-proxy | 按 OpenSSL `subject_hash_old` 规则算出 Android 系统证书文件名，不用于任何安全判定 |
| x509-parser（关闭默认特性） | 0.18.1 | MIT OR Apache-2.0 | tandem-proxy | 取出代理 CA 证书的 DER 主题名；本来就经 rcgen 编译进程序 |
| tauri（`custom-protocol` 特性；经它引入 wry 0.55.1、tao 0.35.3、muda 0.19.3 等）/ tauri-build | 2.11.6 / 2.6.3 | Apache-2.0 OR MIT（tao 为 Apache-2.0） | tandemsec-desktop | 桌面窗口：用系统 WebView 显示本地 Web 界面；构建期生成应用配置与 Windows 图标资源 |

开发依赖（只用于测试，不随产品分发）：hyper、hyper-util（MIT）、tokio-rustls（MIT OR Apache-2.0 OR ISC）。

## 需要留意的传递依赖

均属宽松许可，但不在 MIT / Apache-2.0 之列，对外分发时需要随附许可文本或署名：

| 依赖 | 许可 | 来源 | 说明 |
|---|---|---|---|
| webpki-roots 0.26 / 1.0 | CDLA-Permissive-2.0 | hudsucker、本项目 | 数据许可；分发时随附协议文本 |
| aws-lc-rs / aws-lc-sys | ISC、Apache-2.0、MIT、BSD-3-Clause 组合 | rustls 默认加密后端 | 含 C 代码，构建时编译 |
| ring | Apache-2.0 AND ISC | rcgen 默认特性（经 hudsucker 打开）；tandem-project 直接使用 | 与 aws-lc-rs 同时编译，见下方待办 |
| rustls-webpki、untrusted | ISC | rustls | |
| hyper-tungstenite | BSD-2-Clause | hudsucker（WebSocket） | |
| subtle | BSD-3-Clause | 加密库 | |
| zlib-rs | Zlib | zip（deflate） | |
| unicode-ident | (MIT OR Apache-2.0) AND Unicode-3.0 | 过程宏 | 只在编译期使用 |
| memchr、byteorder | Unlicense OR MIT | 多处；byteorder 经 keyring 的 Linux 存储引入 | 按 MIT 使用 |
| SQLite | 公有领域 | libsqlite3-sys（bundled） | 无需署名 |
| icu_* / zerovec / yoke / zerofrom / tinystr / litemap / writeable / zerotrie / potential_utf | Unicode-3.0 | url → idna（国际化域名） | 分发时随附 Unicode 许可文本 |
| cssparser / selectors / dtoa-short | MPL-2.0 | tauri-codegen → tauri-utils（`html` 处理） | 只在编译期（过程宏）使用，不进入程序 |
| option-ext | MPL-2.0 | tauri → dirs | 未修改源码；分发时随附 MPL 文本 |
| brotli / alloc-no-stdlib / alloc-stdlib | BSD-3-Clause（brotli 另含 MIT） | tauri-codegen、tauri-utils | 内嵌资源压缩 |

## 系统组件（不随程序分发）

桌面窗口（tandemsec-desktop）使用操作系统提供的 WebView，程序只在运行时动态链接或调用，不打包：

| 平台 | 组件 | 许可 | 说明 |
|---|---|---|---|
| Windows | Microsoft Edge WebView2 Runtime | 微软软件许可 | Windows 10/11 通常已自带；缺失时由用户从微软官网安装 |
| Linux | WebKitGTK 4.1 | LGPL-2.1 等 | 动态链接系统库；构建需 `libwebkit2gtk-4.1-dev`，运行需对应运行库 |
| macOS | WKWebView（系统框架） | 随系统 | 无需另装 |

## 外部工具（不随程序分发）

用户自行安装，程序以参数数组启动其可执行文件并读取输出，不链接、不打包。

| 工具 | 核对版本 | 许可 | 调用方 | 用途 |
|---|---|---|---|---|
| Opengrep | 2.1.0 | LGPL-2.1 | `repo scan` | 静态分析，输出 SARIF |
| Gitleaks | 8.30.1 | MIT | `repo secrets` | 密钥识别，输出 SARIF；不使用其内置规则以外的远程规则源 |
| nuclei | 3.4.10 | MIT | `scan … nuclei` | 按本地模板扫描，输出 JSONL |
| httpx（ProjectDiscovery） | 1.12.0 | MIT | `scan … httpx` | HTTP 探测，输出 JSONL |
| Nmap | 7.95 | Nmap Public Source License 0.95 | `scan … nmap` | 端口扫描，输出 XML |
| afrog | 3.1.7 | MIT | `scan … afrog` | 按 POC 扫描 Web 漏洞，结果写 JSON 文件后读回 |
| naabu（ProjectDiscovery） | 2.7.0 | MIT | `scan … naabu` | 端口扫描，输出 JSONL |
| masscan | 1.0.6 | AGPL-3.0 | `scan … masscan` | 大范围端口扫描，`-oJ -` 输出 JSON |
| subfinder（ProjectDiscovery） | 2.17.0 | MIT | `scan … subfinder` | 被动子域收集，输出 JSONL |
| kscan | 1.85 | GPL-3.0 | `scan … kscan` | 端口扫描与服务指纹，结果写 JSON 文件后读回 |
| fscan | 2.0.1 | MIT | `scan … fscan` | 综合端口与服务扫描，`-f json -o` 写文件后读回；默认关闭暴力破解与 POC |
| dddd-next | 源码构建，受限模式需支持 `-no-fallback-scheme`，原生模式另需受控拨号补丁 | LicenseRef-Galact-Internal-Use-1.0（自定义源码可用许可；第三方内容另见其 NOTICE） | `scan … dddd-next` | 独立进程调用；默认 HTTP 指纹与路径探测，显式原生模式增加受控服务、POC 与弱口令；JSON 结果读回，不随 tandemsec 分发 |
| adb（Android SDK Platform-Tools） | 模拟器自带 | Apache-2.0（AOSP 源码） | `android` | 向模拟器推送 CA、设置代理 |
| Sandboxie-Plus | 外部安装 1.19.1 / 驱动 5.74.1（只读查询） | GPL-3.0-or-later，第三方内容另见上游声明 | Windows headless/code 开发适配器 | 经外部 Start.exe 与驱动 ABI 互操作；不复制、链接、加载或打包其实现；成品模板验收未完成 |

> masscan（AGPL-3.0）、kscan（GPL-3.0）、Nmap（Nmap Public Source License）为用户自行安装、由本程序以独立进程调用的外部工具，不链接进 tandemsec，其 copyleft 条款不传染到本程序源码。

dddd-next 的配套源码补丁由该工具仓库维护，不链接进 tandemsec，也不改变其上游依赖许可证：fingerprintx 1.1.15（Apache-2.0）、Nuclei 3.11.1（MIT）、gokrb5/v8 8.4.4（Apache-2.0）、retryabledns 1.0.117（MIT）。各固定副本保留上游许可文件，来源版本、模块校验和与可审查补丁见该仓库的 `third_party/README.md`。不能将独立工具整体视为 Apache-2.0，也不能将本工具未验证的协议当作已支持。

## 待办

- hudsucker 0.25 强制打开 rcgen 的默认特性，导致 ring 与 aws-lc-rs 两套加密后端同时编译。产品化前评估是否统一为一套（影响构建时间与体积，不影响许可）。
- 正式发布前用 `cargo deny` 或等价工具对全依赖树做一次许可审查，生成随附的第三方声明文件。
