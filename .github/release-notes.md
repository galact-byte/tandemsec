v0.2.1 为 dddd-next 补齐了工作台扫描入口，不必再切到命令行启动默认扫描。

## 在工作台运行 dddd-next

进入「观察结果 → 运行扫描」，选择「dddd-next（HTTP 指纹与路径探测）」，每行填写一个已获主动扫描授权的 HTTP / HTTPS 网址。扫描完成后，结果会自动导入并刷新到观察结果列表。

扫描失败会显示原因并保留已填内容，修正后可以直接重试；失败时的“正在扫描”提示也会及时清除。

页面入口只提供 HTTP 指纹识别与路径探测，不开放 POC、弱口令、子域扩展或原生模块。原有命令行与结果导入方式保持可用。

## 配套扫描器与使用说明

dddd-next 不随安装包附带，也不会自动下载。需要自行构建支持 `-no-fallback-scheme` 的配套版本，原版 0.1.53 成品不能直接使用。

本地 Web 工作台可用 `tandemsec web --scanner-dir <扫描器目录>` 指定目录，或从 PATH 查找 `dddd` / `dddd-next`；双击打开的桌面窗口只从 PATH 查找。官网的[扫描器接入说明](https://galact-byte.github.io/tandemsec/guide/scanners)已补充操作步骤，并区分页面与命令行的最低版本要求。

## 下载与升级

三个平台的包均包含命令行程序和桌面窗口。Windows 桌面窗口需要 WebView2 Runtime；Linux 需要 WebKitGTK 4.1；macOS 程序未签名，首次运行可能需要手动放行。macOS / Linux 的证书安装、真实抓包与界面显示仍未实机验证。

从 v0.2.0 升级：关闭程序，备份数据目录，用新包中的两个可执行文件替换旧文件，保留原有数据目录即可。本次没有新增数据库迁移。从 v0.1.3 或更早版本升级前，请先阅读[升级与备份说明](https://galact-byte.github.io/tandemsec/guide/upgrade)。
