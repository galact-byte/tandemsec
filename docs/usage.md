# 使用说明

本文按命令行逐步说明 tandemsec 的完整用法。`-p` 后面写项目名或项目编号；每个命令都可以加 `--help` 查看全部参数。不带参数运行 `tandemsec` 会打开终端界面。

## 数据存放位置

默认在程序同目录下的 `tandemsec-data` 文件夹；也可以用环境变量 `TANDEMSEC_DATA` 或每条命令的 `--data <目录>` 指定。每个项目一个子目录（`projects/<项目编号>/`），里面是项目数据库、流量正文和审计日志；代理用的根证书在 `ca/`。

## 完整流程

不带参数运行 `tandemsec` 会打开终端界面，可以浏览项目、流量、原始结果和漏洞。下面用命令行走一遍完整流程，`-p` 后面写项目名或项目编号。

**1. 建项目，写授权范围**

```sh
tandemsec project new demo
tandemsec rule add -p demo allow domain example.com
tandemsec rule add -p demo deny url_prefix https://example.com/admin
tandemsec asset add -p demo domain example.com
```

规则格式是 `<allow|deny> <host|domain|url_prefix|cidr|repository> <目标>`，默认同时授权 `passive`、`active_scan`、`exploit` 三类操作，可用 `--ops passive,active_scan` 收窄。没有命中 allow 的目标一律视为范围外，deny 优先于 allow；`domain` 规则包含其所有子域。

**2. 抓包**

```sh
tandemsec ca                    # 显示根证书位置和信任方法
tandemsec proxy -p demo         # 在 127.0.0.1:8899 启动代理，Ctrl+C 停止
```

把浏览器代理设为 `127.0.0.1:8899`。拦截 HTTPS 需要先信任根证书，Windows 上按 `ca` 输出的命令导入当前用户的受信任根（`certutil -user -addstore Root ...`），用完可按提示删除。

Android 模拟器（需 root，支持 Android 7–13）可以一键把根证书装进系统证书目录并设置全局代理，用完还原：

```sh
tandemsec android setup --adb "<MuMu 安装目录>/nx_main/adb.exe" --device 127.0.0.1:16416
tandemsec android restore --adb "<MuMu 安装目录>/nx_main/adb.exe" --device 127.0.0.1:16416
```

默认代理为 `10.0.2.2:8899`（模拟器访问本机的地址），可用 `--host`、`--port` 修改；`adb` 在 PATH 上时可省略 `--adb`。证书通过临时挂载装入，模拟器重启后自动失效，但全局代理不会随重启清除，测试结束后请执行 `restore`。设置后需重启目标 App 才会生效。

范围外的请求默认照常转发但标记为范围外；加 `--block` 改为直接返回 403。图片、字体、音视频等静态资源只记录元数据，不保存正文。

```sh
tandemsec history -p demo --url login --in-scope
tandemsec show -p demo <流量编号>
tandemsec replay -p demo <流量编号>     # 需要 active_scan 授权
```

也可以导入浏览器或其他工具导出的 HAR：`tandemsec import -p demo har traffic.har`。

**3. 导入工具结果**

```sh
tandemsec import -p demo nuclei nuclei.jsonl
tandemsec import -p demo httpx httpx.jsonl
tandemsec import -p demo nmap scan.xml          # nmap -oX 输出
tandemsec import -p demo afrog afrog.json        # afrog -json 输出
tandemsec import -p demo naabu naabu.jsonl       # naabu -json 输出
tandemsec import -p demo masscan masscan.json    # masscan -oJ 输出
tandemsec import -p demo subfinder subs.jsonl    # subfinder -oJ 输出
tandemsec import -p demo kscan kscan.json        # kscan -oJ 输出
tandemsec import -p demo fscan fscan.json        # fscan -f json 输出
tandemsec import -p demo dddd-next result.json
```

导入的内容先成为「原始结果」（observation），不会直接进报告。

也可以让 tandemsec 直接运行扫描器，结果按同样的方式导入：

```sh
tandemsec scan -p demo nuclei https://app.example.com/ --template ./my-templates
tandemsec scan -p demo httpx https://app.example.com/ --bin D:/tools/httpx.exe
tandemsec scan -p demo afrog https://app.example.com/ --bin D:/CTF/afrog.exe
tandemsec scan -p demo naabu 192.0.2.10 --ports 80,443,8000-8100 --bin D:/CTF/naabu.exe
tandemsec scan -p demo masscan 192.0.2.10 --ports 80,443 --bin D:/CTF/masscan.exe
tandemsec scan -p demo subfinder example.com --bin D:/CTF/subfinder.exe
tandemsec scan -p demo kscan 192.0.2.10 --bin D:/CTF/kscan.exe
tandemsec scan -p demo fscan 192.0.2.10 --bin D:/CTF/fscan.exe
tandemsec scan -p demo dddd-next https://app.example.com/ --bin D:/tools/dddd.exe
tandemsec scan -p demo nmap 192.0.2.10 --ports 80,443,8000-8100
```

每个目标先按 `active_scan` 授权判定，有一个不在范围内就整次不运行。nuclei 和 httpx 的请求经过 tandemsec 临时启动的本地代理，扫描途中跳到范围外的请求会被拦下，其余写入流量历史；nmap 只接受 IP 地址且不做域名解析。nuclei 只用 `--template` 指定的本地模板；afrog、kscan 用各自已安装的能力，结果写到临时文件再读回。naabu、masscan、nmap 是端口扫描，只接受 IP、不走代理（masscan 必须填 `--ports`）；subfinder 做被动子域收集，接受域名、按 `passive` 授权、只查第三方数据源不碰目标。fscan 做综合端口与服务扫描，接受网址或 IP、不走代理，默认关闭暴力破解与 POC（这两类 HTTP 探测会绕过代理）。扫描器需要自行安装，默认使用 PATH 上的同名程序；Windows 上 Python 的 httpx 包也会装一个同名命令，请用 `--bin` 指向 ProjectDiscovery 的 httpx。Web 界面的原始结果页有「运行扫描」和「导入结果」两个按钮。设计说明见 [ADR 0018](adr/0018-scanner-launch.md)。

dddd-next 默认仍使用受限模式：仅接受 HTTP / HTTPS URL，运行指纹识别与路径探测，不开放 POC、弱口令、子域扩展、端口或模板覆盖。需要支持 `-no-fallback-scheme` 的构建；原 0.1.53 成品不能直接用于此入口。默认查找 PATH 上的 `dddd` 或 `dddd-next`，也可用 `--bin` 指定；工作台「观察结果 → 运行扫描」选择 `dddd-next` 即可启动此模式，填写每行一个完整 HTTP / HTTPS 网址；扫描器从 `web --scanner-dir` 指定的目录或 PATH 查找，不会自动下载。成功后自动刷新观察结果，失败时保留表单输入并显示错误，可修正后重试。结果从独立临时目录读取并自动导入，结束后清理目录；已有完整报告也可由 `import … dddd-next` 导入。

试验功能：可显式启用受控原生模式，需要配套的 dddd-next 受控拨号补丁，不能使用普通旧成品替代：

```sh
# 保留 POC，关闭弱口令；目标必须另有 exploit 授权
tandemsec scan -p demo dddd-next https://app.example.com/ --bin D:/tools/dddd.exe --dddd-native --no-brute --template ./my-templates
# 仅端口与服务识别，按 active_scan 授权
tandemsec scan -p demo dddd-next 192.0.2.10 --bin D:/tools/dddd.exe --dddd-native --ports 21,80,443 --no-poc --no-brute
```

原生模式的 `--no-poc` 与 `--no-brute` 是独立开关；不关闭时默认启用 POC 与弱口令，启动前要求 `exploit` 授权。支持 `--scan-type tcp|syn`、`--host-discovery none|icmp|tcp`、`--concurrency 1..64`、`--no-host-bind`、`--subdomains`、`--no-paths`。HTTP 请求按 URL 校验，原始连接逐个按主机/IP 校验；URL 路径授权不等于整主机授权。派生主机仍须在授权范围内，扫描器结果不会自动扩大允许规则。SYN 的原始发包不可用时明确失败，不降级为 TCP connect，也不会显示为“扫描成功、零结果”：CLI 以非零状态退出，同步 Web 扫描返回 502，后台任务状态为 `failed`。本机 Windows 尚未验证真实 SYN 成功发包。

Web 后端接受 `dddd` 结构化选项；异步启动、查状态和停止分别使用 `POST …/scans`、`GET …/scans/{id}`、`POST …/scans/{id}/stop`。当前页面尚未提供这些完整控件，由前端单独接入。第三方检索已有逐页审批与扫描任务接线；配套补丁的 Nuclei 已接入 Interactsh 运行期逐请求审批，须显式选择 OOB 服务，省略时仍关闭 OOB。headless 和 code 的隔离执行仍处于开发验收，不能将原生模式称为全功能扫描。

试验功能另有默认关闭的 `--dddd-headless`、`--dddd-code`（Web 的 `dddd.headless`、`dddd.code`），必须同时启用原生模式、保留 POC 并取得目标的 `exploit` 授权。当前适配器仅面向 Windows amd64，要求已安装的 Sandboxie-Plus、headless 所需的本地浏览器及配套扫描器；code 模板仍服从 Nuclei 的签名校验。启动会请求 UAC，由独立监督进程临时配置任务沙箱及全局 WFP，可能影响其他正在运行的沙箱；请勿在不能接受该影响时启动。扫描器不以管理员权限运行，DevTools 使用继承管道，不额外开放调试端口。UAC 取消、隔离不可用或清理失败会报错，不回退非隔离运行。最终开发构建已在本地通过真实 headless/签名 code 模板命中与导入、越界接收端检查，以及 Web 停止扫描、正常关闭和强制结束宿主三条清理与配置恢复验收。验证范围仅为 Windows 本地环境，不等于跨平台支持或正式发布；该模式仍默认关闭，不建议作为日常使用入口。架构与故障恢复边界见 [ADR 0020](adr/0020-windows-template-isolation.md)。

### 试验功能：第三方检索与 OOB

以下是 CLI/API 接口，不代表当前页面已提供对应操作。配套扫描器在受控模式下不自动检查版本或更新模板，模板需由维护者事先准备。第三方服务须自行配置和授权；远端端点要求 HTTPS。本地端点只能使用回环地址，不能把远端服务声明为本地以绕过保护。

```sh
tandemsec outbound http service add -p demo fofa https://fofa.info/ --locality external --purpose asset_search
tandemsec outbound service set-key -p demo fofa
```

`set-key` 从标准输入读取密钥并保存到系统凭据存储，不要把密钥写进查询或命令行参数。检索支持 `hunter`、`fofa`、`quake`；服务端点填写 API 的根目录 URL（适配器自行拼接接口路径，FOFA 示例不要再加 `/api/v1/`）。先预览一页，检查真实查询、端点、脱敏结果与单次原文放行，再使用返回的 `id` 批准同一页：

```sh
tandemsec outbound http search -p demo --service fofa --provider fofa --query 'domain="example.com"' --raw-target example.com --page 1 --page-size 10
tandemsec outbound http search -p demo --service fofa --provider fofa --query 'domain="example.com"' --raw-target example.com --page 1 --page-size 10 --preview <id> --approve "已核对本页查询"
```

预览五分钟内有效且只能使用一次；每页需独立预览和批准，不跟随重定向、不自动重试或翻页。严格级别仍禁止远端外发，单次原文放行不覆盖秘密或邮箱保护。人工查询不要求开启 AI。

需要先检索再扫描时，CLI 用 `--asset-search-plan <文件>`，Web 扫描请求用 `asset_search` 数组，每项为 `{"preview":"…","approve":"…","request":{"service":"fofa","provider":"fofa","query":"…","page":1,"page_size":10,"raw_targets":["example.com"]}}`，最多十页。不要先用 `http search --preview` 消费同一个编号；扫描任务会消费审批、导入检索资产并重新检查目标授权，不能因为搜到了就自动扫描范围外主机。

通用结构化请求可用 `outbound http preview -p demo request.json` 预览，再用 `outbound http send -p demo --preview <id> --approve "审批理由" request.json` 发送，或用 `reject --preview <id> --reason "拒绝理由" request.json` 留下拒绝记录而不发送。Interactsh 请求文件使用 `protocol: "interactsh"`，并提供服务名、`operation`（register/poll/deregister）、`correlation_id`、SDK 生成的 `secret`；注册另需 SDK 编码的 `public_key`。会话密钥只在批准发送时注入，不出现在预览和审计正文中；需要服务认证时设置 `authenticated: true`，服务 API Key 仍由系统凭据存储提供。不要提交含会话密钥的请求文件，用完自行安全清理。

Web 端点位于 `/api/projects/{id}/outbound/http`：`GET/POST /services`、`POST /services/{name}/key`、`POST /preview`、`POST /send`、`POST /{preview}/stop`。预览正文为 `{"request":{…}}`，发送正文另含 `id` 与 `approve` 或 `reject`。注册、轮询、注销各自批准；停止不代表可以复用已经消费的编号。

扫描器 OOB 使用同一网关，不需要手工导出 SDK 密钥。先登记 `purpose: oob` 的 Interactsh 服务，再在原生扫描中选择它；服务需要认证时，按上文保存 API Key。示例保持 POC 开启、关闭弱口令，因此仍需 `exploit` 授权：

```sh
tandemsec outbound http service add -p demo oob https://oob.example.com/ --locality external --purpose oob
tandemsec scan -p demo dddd-next https://app.example.com/ --bin D:/tools/dddd.exe --dddd-native --no-brute --oob-service oob
```

扫描等待期间，在另一个终端查看脱敏预览，并对每个新编号独立决定；以下两条 `decide` 是二选一，不要对同一编号重复执行：

```sh
tandemsec outbound http pending -p demo
tandemsec outbound http decide -p demo <id> --approve "已核对本次注册或轮询"
tandemsec outbound http decide -p demo <id> --reject "不允许本次请求"
```

Web 扫描请求在 `dddd` 对象中传入 `"oob_service":"oob"`；用 `GET /api/projects/{id}/outbound/http/pending` 获取待决定列表，向 `POST …/outbound/http/pending/{id}/decide` 提交 `{"approve":"理由"}` 或 `{"reject":"理由"}`。列表含 `id`、`run`、`expires_at`、`content_sha256`、`request`、`raw_targets`、`query` 与 `decision`；`request` 是脱敏后实际预览，凭据只显示类型说明。决定成功只表示已记录，等待中的工作进程仍会重新校验策略、限额和有效期后发送，不代表服务已收到请求。

注册、每次轮询和注销均生成新编号，不能沿用上次批准。过期、已决定或停止后失效的编号不能批准；停止扫描使用扫描任务的 `/stop`，通用 HTTP 的 `/{preview}/stop` 仅用于中止对应正在发送的请求。已发出的请求无法撤回；拒绝注销时不会再联系服务端注销，远端会话可能保留至服务自身过期。当前仅以本地替身服务和真实配套二进制验证，未对公网 Interactsh 或商业检索 API 联测。协议与边界见 [ADR 0019](adr/0019-third-party-outbound.md)。

**4. 白盒：导入代码并扫描**

```sh
tandemsec repo import -p demo ./shop-src --commit 3f2a9c1      # 复制成项目内的只读快照（跳过 .git 与链接）
tandemsec repo list -p demo
tandemsec repo scan -p demo --config ./rules <仓库编号>        # 调用 Opengrep，结果导入为原始结果
tandemsec repo sarif -p demo <仓库编号> result.sarif           # 或导入已有的 SARIF 2.1.0 结果
tandemsec repo secrets -p demo <仓库编号>                      # 调用 Gitleaks 找密钥
tandemsec repo outline -p demo <仓库编号> --file src/app.py    # 类、方法、函数（Java、Python、JavaScript）
tandemsec repo snippet -p demo <仓库编号> src/app.py 42        # 第 42 行所在的函数或附近几行
```

Opengrep 和 Gitleaks 不随程序附带，需要自行安装到 PATH，或用 `--opengrep`、`--gitleaks` 指定路径。`--config` 只接受本地规则文件或目录，不会从网络拉取规则。扫描结果和工具导入一样先成为原始结果，并关联到快照里的文件与行号。`repo secrets` 找到的密钥会登记为脱敏对象，项目里只保存占位符；之后发给外部模型的内容里出现这些值也会被替换。白盒数据的外发规则见 [whitebox-data-protection.md](whitebox-data-protection.md)。

**5. 整理漏洞**

```sh
tandemsec obs list -p demo
tandemsec obs add -p demo --title "q 参数反射型 XSS" --vuln-class xss \
  --url https://example.com/search --param q --severity medium \
  --exchange <流量编号> --screenshot poc.png
tandemsec obs promote -p demo --reason "已手工复现" <原始结果编号>
tandemsec finding set -p demo <漏洞编号> remediation "对输出做 HTML 编码"
tandemsec finding status -p demo --reason "复测确认" <漏洞编号> confirmed
```

只有人能把原始结果提升为漏洞（finding）。用 `finding set` 改过的字段会被锁定，之后的工具导入不会覆盖。

**6. 出报告**

```sh
tandemsec report -p demo --template 模板.docx --out 报告.docx
tandemsec report -p demo --out 报告.html   # 不用模板，内置排版，浏览器直接打开
```

在自己的 Word 模板里写占位符即可，写法和可用字段见 [docs/report-template.md](report-template.md)。报告收录状态为 `confirmed`、`fixed`、`pending_retest` 的漏洞，按严重度排序。`--out` 以 `.html` 结尾时不需要模板，截图直接嵌在文件里，可单独发送；页面不含脚本，目标返回的内容一律转义后显示。

手上只有一份填好内容的旧报告时，可以让模型把它改成模板（需先按第 8 步配置外发服务）：

```sh
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx --service cloud --model m-1 --preview   # 只看将发出的内容和判定
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx --service cloud --model m-1 --approve "已核对预览"
# 在 Word 里检查占位符和循环位置，改好后：
tandemsec report accept 模板.docx
```

样例报告最好只留一两个漏洞。学出来的模板是草稿，执行 `report accept` 之前不能用来出报告；做法和限制见 [ADR 0013](adr/0013-report-template-learning.md)。

**7. 检查项目**

```sh
tandemsec audit -p demo           # 校验审计日志是否被改动
tandemsec project usage -p demo   # 查看数据库、流量正文、审计日志占用
```

项目超过 1024 MiB 时，`project usage` 和启动代理时会给出提醒（只提醒，不阻止写入）；阈值的依据见 [ADR 0004](adr/0004-storage-usage.md)。

**8. 外发设置与模型调用**

```sh
tandemsec outbound status -p demo                     # 外发级别、AI 自主级别、字节上限与已用量、费用预算
tandemsec outbound level -p demo strict               # strict 时不向外部服务发送任何项目数据
tandemsec project autonomy -p demo copilot            # AI 提出、人工确认后执行（autonomous 见第 10 步）
tandemsec outbound service add -p demo local-model http://127.0.0.1:11434 --locality local --protocol ollama
tandemsec outbound service add -p demo cloud https://api.openai.com/v1 --locality external --protocol openai
tandemsec outbound service set-key -p demo cloud       # 粘贴 API Key 后回车，输入不显示
tandemsec outbound service clear-key -p demo cloud     # 从系统凭据存储删除该 Key
tandemsec outbound preview -p demo --service local-model --model m-1 问题.txt   # 只看待发内容与判定，不发送
tandemsec outbound send -p demo --service local-model --model m-1 问题.txt      # 经网关放行后发送，显示还原后的回复
tandemsec outbound send -p demo --service cloud --model m-1 --approve "已核对预览" 问题.txt   # 受控级别下的外部请求需人工批准
tandemsec outbound log -p demo                        # 外发决定记录，不含正文
tandemsec outbound price set -p demo --service cloud --model m-1 --input 2.5 --output 10   # 每百万 token 的单价
tandemsec outbound budget -p demo 20                  # 费用预算，none 表示不设
tandemsec outbound usage -p demo                      # 按服务和模型统计 token 与费用
tandemsec outbound redaction export -p demo           # 显示脱敏映射密钥的恢复文本，和项目备份放在一起
tandemsec outbound redaction import -p demo           # 恢复项目后粘贴恢复文本，存回系统凭据存储
```

调高外发级别或字节上限需要 `--reason` 说明原因。外部服务必须使用 https，发往外部服务的内容会先把密钥、IP、目标域名等替换成占位符，受控级别下还需要人工审批；本地服务（只允许 127.0.0.1 等回环地址）的内容不离开本机，不做替换。自主级别目前只有 `manual` 和 `copilot`。API Key 保存在系统凭据存储里（Windows 凭据管理器、macOS 钥匙串、Linux 的 Secret Service，如 GNOME 钥匙环或 KWallet），不写进项目数据库、审计日志或配置文件；也可以用管道传入，例如 `echo $KEY | tandemsec outbound service set-key -p demo cloud`。Linux 上没有运行 Secret Service 时（常见于无图形界面的服务器）无法保存 Key，命令会报错，不会退回明文保存。说明见 [ADR 0008](adr/0008-api-key-storage.md)。`send` 先做与 `preview` 相同的脱敏和判定，被策略拒绝时记一条拒绝记录并报错；需要人工审批而没有 `--approve` 原因、外部服务没有存 API Key 时直接报错，不写记录、不发送。放行后才发出请求，回复里的占位符只在本机还原后显示，回复本身不写入项目。发送失败时会给出已放行记录的编号。设计说明见 [ADR 0006](adr/0006-outbound-gateway.md)。

费用按人工登记的单价计算，金额不带币种，请自行统一使用同一币种。每次收到回复后记下 token 数和费用，`send` 的回复头会显示本次费用；没有单价或服务未返回 token 数的调用不计费用，`usage` 中单独列出。设了预算后，已花费达到预算时，发往已定价模型的请求会被拒绝并记录；外部服务的模型没有单价时也会被拒绝，因为无法核算，本地服务的未定价模型不受限制。发送前只按已花费判断，最后一次请求可能略超出预算。调高或取消预算、下调单价需要 `--reason`。说明见 [ADR 0011](adr/0011-model-cost-budget.md)。

占位符与原值的对应关系（脱敏映射）只存在本机项目库里，并用每个项目单独的密钥加密；密钥在第一次向外部服务脱敏时生成，存进系统凭据存储，不写进项目目录。把项目目录复制或恢复到另一台机器时，凭据存储里没有这把密钥，外部预览、发送和占位符还原会报错并提示导入，所以备份项目时请用 `redaction export` 记下恢复文本；拿到恢复文本和项目库的人就能读出映射，请和备份同等保管。密钥确实丢失时，`tandemsec outbound redaction reset -p demo --reason "..."` 会删除整张映射并换新密钥，之前回复里的占位符从此无法还原。说明见 [ADR 0009](adr/0009-redaction-mapping-encryption.md)。

**9. Copilot：AI 提议，人工确认后执行**

```sh
tandemsec agent ask -p demo --service local-model --model m-1 --exchange <流量id> "这个接口可能有什么问题？"
tandemsec agent ask -p demo --service local-model --model m-1 --session <会话id> "按刚才的结果继续"   # 继续同一会话
tandemsec agent ask -p demo --service local-model --model m-1 --observation <原始结果id> "这条扫描结果是误报吗？"   # 附上结果指向的源码
tandemsec agent ask -p demo --service local-model --model m-1 --code <仓库id>:src/app.py:42 "这个函数有注入风险吗？"
tandemsec agent list -p demo                          # 会话列表
tandemsec agent show -p demo <会话id>                 # 每一轮的问题、回复与提议状态
tandemsec agent approve -p demo <提议id>              # 发送这条请求（仍按授权范围检查）
tandemsec agent reject -p demo <提议id> --reason "不需要"
```

需要先把自主级别设为 `copilot`；`manual` 下 `agent ask` 直接报错，不向模型发送任何内容。每一轮把启用的授权规则、`--exchange` 指定的流量（以及本会话提议产生的流量）和之前各轮的问答作为不可信数据交给模型，经与 `outbound send` 相同的预览、审批与放行流程发出；外部服务在受控级别下同样需要 `--approve`。模型回复里提出的请求只记为待确认的提议，不会自动发送；它给出的分析记为来源为 AI 的 Observation，需要人工提升才会成为 Finding。`approve` 把提议交给重放发送，按 `active_scan` 授权判定，范围外的请求被拦截并记录，提议记为失败；每条提议只能批准或驳回一次。执行结果会在下一轮带给模型。提问、流量和以往提议里出现的 URL 会先在本地按 `active_scan` 判定是否在范围内，结果随问题一起发给模型，避免模型因主机名被脱敏而误判范围；真正发送时仍会重新判定。模型想看更多源码时会在回复末尾以 `code` 行列出，可以给行号，也可以只给函数名（如 `Req.getValue`），本地会换算成该函数的起始行并给出可直接使用的 `--code` 参数；文件或函数不存在的请求会被忽略并说明原因。源码不会自动发送，是否在下一轮附上由人决定。设计说明见 [ADR 0010](adr/0010-copilot-agent-loop.md)。

**10. Autonomous：在限制内自主执行**

```sh
tandemsec project autonomy -p demo autonomous --reason "靶场环境，允许自动执行"
tandemsec agent run -p demo --service local-model --model m-1 --max-turns 10 --max-requests 20 --max-minutes 30 "枚举 /api 下的接口并检查未授权访问"
tandemsec agent runs -p demo                          # 任务列表：状态、停止原因、已用轮数与请求数
tandemsec agent takeover -p demo <任务id>             # 人工接管：下一步之前暂停，未执行的提议按 Copilot 流程处理
tandemsec agent resume -p demo <任务id>               # 在当前终端继续，时间限制重新计算
tandemsec agent stop -p demo                          # 紧急停止本项目所有运行中和暂停中的任务（可带任务id只停一个）
```

只有自主级别为 `autonomous` 的项目能开始或继续自动执行；设成 `autonomous` 必须附 `--reason` 并写入审计。自动执行只是替人批准模型提出的请求，其余检查全部照旧：每条请求仍按 `active_scan` 重新做授权判定，模型调用仍经过脱敏、外发级别和预算判定。所有限制都在项目库里检查，执行进程每走一步前重新读取状态，所以在另一个终端执行 `takeover`、`stop` 或把自主级别改回 `copilot`，正在运行的任务会在下一个请求或模型调用之前停下（已发出的单个请求不会被打断）。

任务的结束方式：模型某一轮不再提出请求时成功结束；轮数、请求数或时间用完时记为超时；模型调用失败或被外发网关拒绝（如预算不足）时记为失败；请求超出授权范围（请求不会发出）、外发级别要求人工放行模型调用、模型要求查看源码、人工接管或自主级别被降低时暂停，等人决定继续还是停止；紧急停止记为取消。设计说明见 [ADR 0015](adr/0015-autonomous-runs.md)。

**11. Web 界面**

```sh
tandemsec web                 # 在 127.0.0.1:8898 启动并打开浏览器
tandemsec web --port 0 --no-open   # 自动选端口，只打印链接
```

终端里打印的链接带本次运行的访问令牌，不要分享；程序退出后令牌失效。首次打开无项目时，可直接点击启动页的“新建项目”或按场景卡片快速创建；已有历史项目时，界面会记住上次打开的项目（无记录时优先打开最近活跃项目），可通过顶栏项目切换器搜索、按生效/已归档筛选、通过场景与短 ID 区分同名项目，或在侧栏“项目”页浏览、归档、重新激活历史项目及清理已归档流量正文。

界面已覆盖完整日常工作流：在“授权范围”和“资产”页可直接增改规则与状态；在“流量”页可启停仅监听 `127.0.0.1` 的本机 HTTPS 抓包代理、下载 CA 证书并重放请求；在“观察结果”和“发现”页可手动记录、导入/运行扫描、提升或驳回线索、修改发现状态及人工编辑锁定字段；在“白盒代码”页可导入只读源码快照、运行 Opengrep / Gitleaks 或导入 SARIF 并浏览符号大纲；在“报告”页可导出单文件 HTML 或按 Word 模板生成 `.docx`，并支持先脱敏预览再放行的模板学习与草稿转正；在“Copilot”页可配置外发策略、系统凭据库 API Key 与模型服务，按“脱敏预览 → 确认放行”提问并审批模型提议。界面默认浅色，顶栏右上角可切换深色，选择会记在当前浏览器里。设计说明见 [ADR 0012](adr/0012-web-interface.md)。

桌面窗口：运行 `tandemsec-desktop`（Windows 上双击 `tandemsec-desktop.exe`）会在独立窗口里打开同一个 Web 界面，不需要浏览器，也不用复制链接。它和 `tandemsec` 使用同一个数据目录（`TANDEMSEC_DATA`，否则为程序同目录下的 `tandemsec-data`），把两个程序放在同一文件夹即可共用项目。窗口只显示本地界面，不会跳转到外部网站。Windows 需要系统自带的 WebView2 Runtime，Linux 需要安装 WebKitGTK 4.1 运行库。设计说明见 [ADR 0016](adr/0016-desktop-window.md)。

**12. 项目结束后释放空间**

```sh
tandemsec project archive -p demo --reason "测试结束"          # 归档后项目只读
tandemsec project purge-bodies -p demo --reason "报告已交付"   # 删除流量正文
```

清除只对已归档项目生效。请求与响应的方法、URL、头和状态码保留；被 `confirmed`、`fixed`、`pending_retest` 漏洞引用的流量正文也保留，其余正文删除后无法恢复，需要完整流量时请先备份项目目录。需要继续写入时用 `project reactivate` 恢复。
