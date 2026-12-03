# 下载与启动

当前正式版本为 **v0.2.1**。命令行程序不依赖 Python、Node.js 或 Java，解压即可运行。

## 1. 选择并下载压缩包

| 平台 | 下载链接 | 实机验证状态 | 桌面窗口运行条件 |
|---|---|---|---|
| Windows x86-64 | [tandemsec-v0.2.1-windows-x64.zip](https://github.com/galact-byte/tandemsec/releases/download/v0.2.1/tandemsec-v0.2.1-windows-x64.zip) | 已实机验证 | 需要 Microsoft Edge WebView2 Runtime（Windows 11 及新版 Windows 10 通常已自带） |
| macOS Apple Silicon | [tandemsec-v0.2.1-macos-arm64.tar.gz](https://github.com/galact-byte/tandemsec/releases/download/v0.2.1/tandemsec-v0.2.1-macos-arm64.tar.gz) | 仅 CI 构建与自动测试，未实机验证 | 程序未签名，首次打开可能需要在系统设置中手动放行 |
| Linux x86-64 | [tandemsec-v0.2.1-linux-x64.tar.gz](https://github.com/galact-byte/tandemsec/releases/download/v0.2.1/tandemsec-v0.2.1-linux-x64.tar.gz) | 仅 CI 构建与自动测试，未实机验证 | 需要系统已安装 WebKitGTK 4.1（`libwebkit2gtk-4.1`） |

也可以在 [GitHub Releases](https://github.com/galact-byte/tandemsec/releases/tag/v0.2.1) 查看版本更新说明与全部发布包。

## 2. 完整解压

请把压缩包**完整解压**到一个独立文件夹（例如 `D:\Tools\tandemsec`），不要直接在压缩软件里双击运行，也不要解压到需要管理员权限才能写入的目录（例如 `C:\Program Files`）。

解压后目录里包含这些内容：

| 文件或目录 | 用途 |
|---|---|
| `tandemsec-desktop.exe`（或 `tandemsec-desktop`） | 桌面图形窗口，双击即可使用 |
| `tandemsec.exe`（或 `tandemsec`） | 命令行程序、终端界面与本地 Web 服务 |
| `LICENSE` / `README.md` | 许可协议与简明说明 |
| `tandemsec-data/`（首次运行后自动生成） | 项目数据库、流量正文、审计日志与本地代理根证书 |

::: tip 把两个可执行文件放在同一目录
`tandemsec-desktop` 和 `tandemsec` 默认都会读写程序同目录下的 `tandemsec-data`。把它们放在一起，桌面窗口与命令行就会自动共享所有项目。

如果想把数据存到别的位置，可以设置环境变量 `TANDEMSEC_DATA`，或在每条命令行里传 `--data <目录>`。
:::

## 3. 打开工作台

### 方式 A：双击打开桌面窗口（推荐新手）

在解压目录里直接双击 `tandemsec-desktop.exe`。程序会自动在本地 `127.0.0.1` 启动工作台并在独立窗口里打开。

如果双击没有反应，或者提示缺少 WebView2：
1. 确认压缩包已完整解压，而不是在压缩包预览窗口里直接点开。
2. 前往微软官方页面下载安装 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/#download-section)。
3. 也可以先用下面的「方式 B」在普通浏览器里打开，功能完全一致。

### 方式 B：用浏览器打开本地 Web 界面

在解压目录打开终端，运行：

```sh
# Windows PowerShell
.\tandemsec.exe web

# macOS / Linux
./tandemsec web
```

程序会在 `127.0.0.1:8898` 启动并尝试自动打开浏览器。运行期间**请保持这个终端窗口不要关闭**。

::: warning 不要分享终端里打印的链接
本地 Web 界面只在 `127.0.0.1` 监听，并附带本次运行随机生成的访问令牌，用于防止本机其他网页跨站调用。程序退出后令牌自动失效。
:::

如果希望自动选择空闲端口、不自动弹浏览器，可以运行：

```sh
tandemsec web --port 0 --no-open
```

### 方式 C：打开终端界面（TUI）

不带任何参数运行 `tandemsec`（Windows 下为 `.\tandemsec.exe`），即可进入纯键盘终端界面，浏览项目、流量、观察结果和漏洞。

## 下一步

工作台打开之后，进入 [10 分钟导出第一份报告](/guide/first-report)，走完你的第一次完整体验。
