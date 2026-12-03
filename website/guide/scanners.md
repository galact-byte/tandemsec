# 接入外部扫描器

tandemsec 不内置漏洞扫描引擎，而是让你**按需接入自己已安装的扫描器**：既可以直接把已跑出的结果文件导入工作台，也可以由 tandemsec 在授权范围校验之后直接拉起扫描器并自动归并结果。

## 支持的工具一览

| 工具 | 工作台启动 / 命令行 `scan` | 导入已有输出 (`import`) | 说明 |
|---|---|---|---|
| `nuclei` | 支持 | 支持（JSONL） | 运行 HTTP 模板，可用 `--template` 指定本地模板；流量经本地代理拦截范围外请求 |
| `httpx` | 支持 | 支持（JSONL） | 流量经临时本地代理拦截范围外请求 |
| `afrog` | 支持 | 支持（`-json`） | 结果写入临时文件后自动读回 |
| `nmap` | 支持 | 支持（`-oX` XML） | 端口扫描，仅接受 IP 地址，不做域名解析，不走代理 |
| `naabu` | 支持 | 支持（`-json`） | 端口扫描，仅接受 IP，不走代理 |
| `masscan` | 支持 | 支持（`-oJ`） | 端口扫描，仅接受 IP，必须传 `--ports`，不走代理 |
| `subfinder` | 支持 | 支持（`-oJ`） | 被动子域收集，按 `passive` 授权，只查第三方数据源，不直接碰目标 |
| `kscan` | 支持 | 支持（`-oJ`） | 结果写临时文件后自动读回 |
| `fscan` | 支持 | 支持（`-f json`） | 接受网址或 IP，不走代理，默认关闭暴力破解与 POC |
| `dddd-next` | 支持 | 支持（JSON） | HTTP 指纹识别与路径探测，结果自动导入；页面需 v0.2.1 起，命令行需 v0.2.0 起，均需配套扫描器 |

所有导入和扫描结果都会先进入 **观察结果**，按资产与漏洞类别自动归并，不会直接进报告，也不会覆盖你手工改过的发现字段。

## 方式 A：导入已跑好的扫描结果

如果外部工具已经在别的终端跑完了，直接导入即可，不需要重新扫一遍。

- **在工作台里**：进入左侧栏 **观察结果** 页，点击 **导入结果**，选择工具类型和文件。
- **在命令行里**：

```sh
tandemsec import -p demo nuclei nuclei.jsonl
tandemsec import -p demo httpx httpx.jsonl
tandemsec import -p demo nmap scan.xml
tandemsec import -p demo afrog afrog.json
tandemsec import -p demo naabu naabu.jsonl
tandemsec import -p demo masscan masscan.json
tandemsec import -p demo subfinder subs.jsonl
tandemsec import -p demo kscan kscan.json
tandemsec import -p demo fscan fscan.json
tandemsec import -p demo dddd-next result.json
```

## 方式 B：由 tandemsec 直接运行扫描器

在工作台 **观察结果** 页点击 **运行扫描**，选择工具并填写目标，或用命令行 `tandemsec scan`：

```sh
tandemsec scan -p demo nuclei https://app.example.com/ --template ./my-templates
tandemsec scan -p demo httpx https://app.example.com/ --bin D:/tools/httpx.exe
tandemsec scan -p demo afrog https://app.example.com/ --bin D:/tools/afrog.exe
tandemsec scan -p demo naabu 192.0.2.10 --ports 80,443,8000-8100 --bin D:/tools/naabu.exe
tandemsec scan -p demo masscan 192.0.2.10 --ports 80,443 --bin D:/tools/masscan.exe
tandemsec scan -p demo subfinder example.com --bin D:/tools/subfinder.exe
tandemsec scan -p demo kscan 192.0.2.10 --bin D:/tools/kscan.exe
tandemsec scan -p demo fscan 192.0.2.10 --bin D:/tools/fscan.exe
tandemsec scan -p demo dddd-next https://app.example.com/ --bin D:/tools/dddd.exe
tandemsec scan -p demo nmap 192.0.2.10 --ports 80,443,8000-8100
```

### 使用 dddd-next 前先确认版本

从工作台页面直接启动需要 **v0.2.1 及以上版本**；命令行直接启动从 v0.2.0 起支持。v0.1.3 及更早的发布包只能导入已有结果。直接启动均需下面的配套扫描器。

- **工作台操作**：进入 **观察结果 → 运行扫描**，工具选择 **dddd-next（HTTP 指纹与路径探测）**，每行填写一个完整网址（例如 `https://app.example.com/`）。目标须已在 **授权范围** 中允许 **主动扫描**；运行成功后自动刷新观察结果，失败则保留输入并显示原因，可修正后重试。
- **默认模式**：只接受 HTTP / HTTPS 网址，运行指纹识别与路径探测，不启用 POC、弱口令、子域扩展，也不接受端口或模板覆盖。
- **扫描器要求**：需要支持 `-no-fallback-scheme` 的配套构建，原版 0.1.53 成品不能直接用于此入口。命令行可用 `--bin` 指定程序；工作台页面不填写程序路径，本地 Web 服务从 `--scanner-dir` 指定的目录或 PATH 中查找 `dddd` / `dddd-next`。双击打开的桌面窗口只从 PATH 查找。
- **结果处理**：扫描结果从独立临时目录读回并自动导入，结束后清理临时目录；完整 JSON 报告仍可通过 `import` 导入。

例如，已将配套的 `dddd.exe` 放在 `D:/tools/scanners` 中，可以这样启动本地 Web 工作台，无需修改系统 PATH：

```sh
tandemsec web --scanner-dir D:/tools/scanners
```

启动后打开终端显示的本机网址，再按上面的工作台步骤操作。Windows PowerShell 下请将命令中的 `tandemsec` 写作 `./tandemsec.exe`。

::: warning 还有一种进阶模式，新手不用开
`dddd-next` 另有一个需要手动加 `--dddd-native` 才会启用的进阶模式。它要用专门打过补丁的扫描器，只能在命令行里开，工作台页面没有这个选项。其中隔离运行的部分仅限 Windows，启用时会弹出管理员权限确认，并临时改动系统的网络过滤规则和沙箱设置，可能影响本机上其他正在运行的沙箱。

按上面的默认方式使用就够了，不需要也不建议新手自己开启。想了解细节，可以看仓库里的 [使用说明](https://github.com/galact-byte/tandemsec/blob/main/docs/usage.md)。
:::

### 授权与防越界机制

1. **启动前统一判定**：除 `subfinder` 按 `passive` 判定、`dddd-next` 原生模式开启 POC 或弱口令时按 `exploit` 判定外，其余扫描器在启动前都会把每个目标按 `active_scan` 过本地授权判定。**只要有一个目标不在范围内，整次扫描直接拒绝运行。**
2. **HTTP 工具途中防跳转越界**：`nuclei`、`httpx`、`afrog` 和默认受限模式的 `dddd-next` 流量经过 tandemsec 临时启动的本地代理，扫描途中如果重定向或跳转到授权范围之外，请求会被直接拦下，范围内的流量则同步记入项目流量历史。
3. **无 Shell 拼接**：外部工具一律以参数数组直接调用，不经由 shell 拼接命令。

::: warning Windows 上使用 `httpx` 的常见坑
如果你装过 Python 的 `httpx` 包，系统 PATH 里可能存在一个同名的 Python `httpx` 命令，而不是 ProjectDiscovery 的安全探测工具。请务必通过 `--bin` 显式指向 ProjectDiscovery 的 `httpx.exe`。
:::
