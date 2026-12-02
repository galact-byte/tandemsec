# ADR 0018：由 tandemsec 启动外部扫描器

- 状态：已采纳
- 日期：2026-11-28
- 相关：[设计文档](../design.md) §8.2；ADR 0002；实现 `crates/tandem-project/src/scan.rs`、`crates/tandemsec/src/lib.rs`（`scan` 子命令）、`crates/tandemsec/src/web.rs`（运行扫描入口）；用例 `crates/tandem-project/tests/scan.rs`、`crates/tandemsec/tests/scan.rs`

## 实际问题

此前 nuclei、httpx、nmap 只能由用户自己运行，再用 `tandemsec import` 导入结果。工具在本程序之外运行时，授权范围检查无从介入：目标写错、模板跟随重定向、用户配置文件里的代理或上传设置，都可能把扫描流量发到范围外，或把结果交给第三方服务。

## 决定

- 新增 `tandemsec scan -p <项目> <nuclei|httpx|afrog|nmap|naabu|masscan|subfinder|kscan|fscan|dddd-next> <目标>...`，Web 界面的原始结果页提供扫描入口；dddd-next 已接通 Web 后端，页面工具选项待补。结果按 `import` 相同的校验与单事务写入流程保存为工具原始结果，每次运行写审计（`tool.ran` / `tool.denied` / `tool.imported`）。
- 启动前逐个目标按 `active_scan` 做本地授权判定，判定与代理、重放共用同一入口（ADR 0002）。任一目标被拒绝则整次不启动，并记 `tool.denied`。
- nuclei、httpx 与 afrog 的流量强制经过 tandemsec 代理：CLI 自动在 127.0.0.1 随机端口启动一个只服务本次扫描的代理，按工具客户端处理，范围外请求直接拒绝，其余写入流量历史。只接受回环地址作为代理，防止扫描流量经由其他代理绕过检查。
- nmap 不能使用 HTTP 代理，只接受字面 IP 地址并加 `-n`，不做域名解析，不会扫描未经判定的主机。
- 以参数数组启动，参数按各工具源码中的参数定义核对（nuclei `cmd/nuclei/main.go`、httpx `runner/options.go`、afrog `pkg/config/options.go`，nmap 参考手册）。目标中含逗号时拒绝，因为 `-u`、`-t`、`-proxy` 会按逗号拆分。目标参数：afrog/kscan 用 `-t`，naabu 用 `-host`，subfinder 用 `-d`，fscan 用 `-h`，nmap/masscan 用位置参数，其余 HTTP 工具用 `-u`。
- 关闭会产生额外外联的功能：nuclei 加 `-no-interactsh`、`-disable-update-check`，httpx 加 `-disable-update-check`；传入空的 `-config` 文件，避免用户默认配置重新打开这些功能。httpx 另加 `-no-fallback-scheme`：httpx 1.12.0 对 `http://` 目标默认先试 HTTPS，经代理时这次尝试以 502 失败并被当作结果输出，实际的 HTTP 响应反而不报告（实机复现）。afrog 加 `-disable-update-check`、`-silent`、`-doh`（不额外写 HTML 报告），不传 `-oob`（带外回连需显式开启）；实机确认：剥离代理变量并加 `-disable-update-check` 后，afrog 启动时不再发起任何非目标外联（默认会连百度做 POC 更新检查）。
- 子进程环境中剔除代理相关变量（`HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY`，不区分大小写）、`ENABLE_CLOUD_UPLOAD` 以及 `PDCP_`、`NUCLEI_`、`HTTPX_` 前缀变量，防止改走其他代理、豁免主机或上传到 ProjectDiscovery Cloud。
- nuclei 只使用 `--template` 指定的本地模板文件或目录，不自动下载模板库。afrog 使用其已安装的 POC 库（`~/afrog-pocs`），不接受 `--template`。
- afrog 把结果写到 `-json` 指定的文件而非标准输出（`pkg/report/json.go` 的 `JsonResult`，严重度键为 `infoseg`）：程序在临时目录建一个文件传给它，运行后读回再删除。kscan（`-oJ <文件>`）、fscan（`-f json -o <文件>`）同理。其余工具读标准输出。fscan 自带暴力破解与 POC，默认用 `-nobr`、`-nopoc` 关闭——它们的 HTTP 探测不走代理、会绕过授权拦截，只保留端口与服务识别。
- 端口扫描类（nmap、naabu、masscan）与指纹类（kscan）自己做 TCP 探测，不能走 HTTP 代理；naabu、masscan 只接受 IP 目标（`-host` / 位置参数，加 `-n` 等不解析域名），kscan 接受网址或 IP（`-t`）。masscan 没有默认端口，必须传 `--ports`；masscan `-oJ -` 输出 JSON 到标准输出（`src/out-json.c`），结构为 `[{ip, timestamp, ports:[{port,proto,status,...}]}]`。naabu `-json` 输出每行一个开放端口（`pkg/runner/output.go` `jsonResult`）。
- subfinder 做被动子域收集，只查第三方数据源、不触碰目标：它按 `passive` 授权判定（其余扫描器按 `active_scan`），接受域名（`-d`），不走代理，输出每行一个子域（`{host, input, source}`）。
- dddd-next 默认保留 HTTP / HTTPS 指纹与路径探测的受限模式。开发构建另提供显式受控原生模式，CLI 用 `--dddd-native`，Web 用 `dddd` 结构化选项；两者共用执行器。依赖配套的受控拨号补丁，不能只移除限制参数或使用普通旧成品。结果写入私有工作目录的 `output/<运行目录>/result.jsonl`，只读回一个运行目录的 JSON 文件，成功、失败与停止均清理目录；不解析人类可读标准输出。
- dddd-next 原生模式保留 HTTP URL/路径判定，另由回环、每任务独立凭据的 Rust 通道转发 TCP/UDP；每次连接复用原有范围判定与审计。POC 或弱口令启用时要求 `exploit`，全部关闭时为 `active_scan`；子进程不能自报较低操作类别来借用授权。被拒请求在流量历史中仍记为范围外，不借用另一操作类别回填。DNS、Kerberos 与模板 DSL 的客户端按执行实例接入受控拨号，关闭时取消在途查询；不允许通道失败后直连。
- ICMP/SYN 由 Rust 受控执行器委托经校验的目标，子进程使用参数数组并在取消时清理；SYN 原始发包不可用时错误传至最终运行状态：CLI 非零退出，同步 Web 返回 502，后台任务为 `failed`；不静默回退 TCP connect，也不报告“成功、零结果”。本机已验证 ICMP，真实 SYN 成功发包尚未验证。
- 原生模式接受端口、本地模板、发现方式及有界并发等结构化设置；POC 和弱口令可独立关闭，用户显式模板不被自动指纹映射过滤。第三方检索、Interactsh/OOB、headless/code 的完整执行仍未交付；页面完整控件另行交接，不因后端测试通过宣称全功能完成。
- Web 后台扫描提供启动、状态和停止入口，同一项目不并发启动第二个后台扫描；Web 正常关闭会取消并等待扫描退出。同步 `/scan` 仍保留兼容性，长扫描推荐后台接口。
- dddd-next 必须支持 `-no-fallback-scheme`，由适配器显式传入。原 0.1.53 成品的底层 httpx 会优先尝试 HTTPS，经代理失败后可能报告 502 而不探测原 HTTP URL；在 dddd-next 中将保留协议作为默认关闭的可选参数，不改变其普通独立扫描默认值。未支持此参数的成品拒绝启动，不通过移除代理或放宽授权绕过兼容性问题。
- 可执行文件默认取 PATH 上的同名程序，可用 `--bin` 指定。dddd-next 兼容 `dddd`、`dddd-next` 两种名称；Web 后端优先取 `--scanner-dir`，再查 PATH，页面不能指定任意可执行文件。Windows 上 Python 的 httpx 包会在 PATH 上放一个同名命令，与 ProjectDiscovery 的 httpx 不是同一个程序，文档提示用 `--bin` 指定。

## 不采用的方案

- 只做导入、不启动工具：无法在发包前做授权判定，也无法拦住扫描过程中的重定向。
- 为扫描器另写一套授权逻辑：两套规则容易出现不一致，违背“授权校验是唯一通道”的约束。
- 内置或自动下载扫描器与 nuclei 模板库：增加分发体积和许可证负担（nmap 使用 Nmap Public Source License），且模板库更新不受用户控制。

## 后果

- 用户需要自行安装扫描器；程序不打包、不链接它们，许可证登记见 [第三方许可](../third-party-licenses.md) 的“外部工具”一节。
- 扫描中被代理拒绝的请求会让工具报告连接错误，结果可能少于直接运行工具时的结果。
- nmap 的流量不经过代理，不出现在流量历史中，其范围控制只依赖启动前的目标判定与 `-n`。
- Windows 实机验证：nuclei 3.4.10（本地模板）经自动代理扫描本地靶站并导入 1 条结果，流量历史记录了请求；nmap 7.95 导入开放端口；范围外目标被拒绝且未启动工具；httpx 1.12.0 经自动代理探测得到 200 / 302，跟随到范围外的重定向被代理以 403 拒绝、未到达目标。nuclei / httpx / nmap 另在真实靶场（VM 上 pikachu、shiro 容器）跑通，nuclei 用本机 nuclei-templates 命中 30 条。afrog 3.1.7 在 VM 靶场（pikachu 容器）经自动代理扫描命中 3 条（含一条 high 的 .git 泄露），流量进历史、范围外目标被拒、审计完整；初次实机还暴露 afrog 不接受 `-no-color`（已移除）。naabu 2.7.0、subfinder 2.17.0、kscan 1.85 在 VM 靶场实机跑通（naabu 4 个端口、kscan 8 条服务指纹含 ssh/mysql/http、subfinder 被动枚举 example.com 子域）；masscan 1.0.6 启动与范围判定正确，但本机无 Npcap 原始套接字权限、SYN 扫描命中 0（环境限制，非程序缺陷）。fscan 2.0.1 在 VM 靶场跑通，导入 16 条（8 开放端口 + 8 服务指纹含 ssh/mysql/http），范围外被拒、审计完整。macOS / Linux 未实机验证。
