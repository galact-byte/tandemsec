# tandemsec

单人、本地运行的手工安全测试工作台：按授权范围抓包和重放，导入扫描工具结果，把原始结果整理成经人工确认的漏洞，最后填进自己的 Word 报告模板。所有数据只存在本机，不联网同步，不需要 API Key。

当前是 M1「人工工作台」阶段的开发版本（`tandemsec` 为暂定名）。AI 协作、外发网关和 Web 界面还没有实现，计划见 [PLAN.md](PLAN.md)。

## 下载

仓库没有正式发布版。可执行文件由 GitHub Actions 的 **Manual build** 工作流手动构建：在 Actions 页面运行该工作流，完成后在运行详情的 Artifacts 中下载对应平台的包。

| Artifact | 内容 |
|---|---|
| `tandemsec-windows-latest` | `tandemsec.exe` |
| `tandemsec-ubuntu-latest` | `tandemsec`（Linux） |
| `tandemsec-macos-latest` | `tandemsec`（macOS） |

Artifact 保留 3 天。程序是单个可执行文件，无需安装运行时。Linux 和 macOS 版本只经过 CI 编译与自动化测试，证书安装、真实抓包和终端显示效果未实机验证。

## 数据存放位置

默认在程序同目录下的 `tandemsec-data` 文件夹；也可以用环境变量 `TANDEMSEC_DATA` 或每条命令的 `--data <目录>` 指定。每个项目一个子目录（`projects/<项目编号>/`），里面是项目数据库、流量正文和审计日志；代理用的根证书在 `ca/`。

## 快速上手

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
tandemsec import -p demo dddd-next result.json
```

导入的内容先成为「原始结果」（observation），不会直接进报告。

**4. 整理漏洞**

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

**5. 出报告**

```sh
tandemsec report -p demo --template 模板.docx --out 报告.docx
```

在自己的 Word 模板里写占位符即可，写法和可用字段见 [docs/report-template.md](docs/report-template.md)。报告收录状态为 `confirmed`、`fixed`、`pending_retest` 的漏洞，按严重度排序。

手上只有一份填好内容的旧报告时，可以让模型把它改成模板（需先按第 7 步配置外发服务）：

```sh
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx --service cloud --model m-1 --preview   # 只看将发出的内容和判定
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx --service cloud --model m-1 --approve "已核对预览"
# 在 Word 里检查占位符和循环位置，改好后：
tandemsec report accept 模板.docx
```

样例报告最好只留一两个漏洞。学出来的模板是草稿，执行 `report accept` 之前不能用来出报告；做法和限制见 [ADR 0013](docs/adr/0013-report-template-learning.md)。

**6. 检查项目**

```sh
tandemsec audit -p demo           # 校验审计日志是否被改动
tandemsec project usage -p demo   # 查看数据库、流量正文、审计日志占用
```

项目超过 1024 MiB 时，`project usage` 和启动代理时会给出提醒（只提醒，不阻止写入）；阈值的依据见 [ADR 0004](docs/adr/0004-storage-usage.md)。

**7. 外发设置与模型调用**

```sh
tandemsec outbound status -p demo                     # 外发级别、AI 自主级别、字节上限与已用量、费用预算
tandemsec outbound level -p demo strict               # strict 时不向外部服务发送任何项目数据
tandemsec project autonomy -p demo copilot            # AI 提出、人工确认后执行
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

调高外发级别或字节上限需要 `--reason` 说明原因。外部服务必须使用 https，发往外部服务的内容会先把密钥、IP、目标域名等替换成占位符，受控级别下还需要人工审批；本地服务（只允许 127.0.0.1 等回环地址）的内容不离开本机，不做替换。自主级别目前只有 `manual` 和 `copilot`。API Key 保存在系统凭据存储里（Windows 凭据管理器、macOS 钥匙串、Linux 的 Secret Service，如 GNOME 钥匙环或 KWallet），不写进项目数据库、审计日志或配置文件；也可以用管道传入，例如 `echo $KEY | tandemsec outbound service set-key -p demo cloud`。Linux 上没有运行 Secret Service 时（常见于无图形界面的服务器）无法保存 Key，命令会报错，不会退回明文保存。说明见 [ADR 0008](docs/adr/0008-api-key-storage.md)。`send` 先做与 `preview` 相同的脱敏和判定，被策略拒绝时记一条拒绝记录并报错；需要人工审批而没有 `--approve` 原因、外部服务没有存 API Key 时直接报错，不写记录、不发送。放行后才发出请求，回复里的占位符只在本机还原后显示，回复本身不写入项目。发送失败时会给出已放行记录的编号。设计说明见 [ADR 0006](docs/adr/0006-outbound-gateway.md)。

费用按人工登记的单价计算，金额不带币种，请自行统一使用同一币种。每次收到回复后记下 token 数和费用，`send` 的回复头会显示本次费用；没有单价或服务未返回 token 数的调用不计费用，`usage` 中单独列出。设了预算后，已花费达到预算时，发往已定价模型的请求会被拒绝并记录；外部服务的模型没有单价时也会被拒绝，因为无法核算，本地服务的未定价模型不受限制。发送前只按已花费判断，最后一次请求可能略超出预算。调高或取消预算、下调单价需要 `--reason`。说明见 [ADR 0011](docs/adr/0011-model-cost-budget.md)。

占位符与原值的对应关系（脱敏映射）只存在本机项目库里，并用每个项目单独的密钥加密；密钥在第一次向外部服务脱敏时生成，存进系统凭据存储，不写进项目目录。把项目目录复制或恢复到另一台机器时，凭据存储里没有这把密钥，外部预览、发送和占位符还原会报错并提示导入，所以备份项目时请用 `redaction export` 记下恢复文本；拿到恢复文本和项目库的人就能读出映射，请和备份同等保管。密钥确实丢失时，`tandemsec outbound redaction reset -p demo --reason "..."` 会删除整张映射并换新密钥，之前回复里的占位符从此无法还原。说明见 [ADR 0009](docs/adr/0009-redaction-mapping-encryption.md)。

**8. Copilot：AI 提议，人工确认后执行**

```sh
tandemsec agent ask -p demo --service local-model --model m-1 --exchange <流量id> "这个接口可能有什么问题？"
tandemsec agent ask -p demo --service local-model --model m-1 --session <会话id> "按刚才的结果继续"   # 继续同一会话
tandemsec agent list -p demo                          # 会话列表
tandemsec agent show -p demo <会话id>                 # 每一轮的问题、回复与提议状态
tandemsec agent approve -p demo <提议id>              # 发送这条请求（仍按授权范围检查）
tandemsec agent reject -p demo <提议id> --reason "不需要"
```

需要先把自主级别设为 `copilot`；`manual` 下 `agent ask` 直接报错，不向模型发送任何内容。每一轮把启用的授权规则、`--exchange` 指定的流量（以及本会话提议产生的流量）和之前各轮的问答作为不可信数据交给模型，经与 `outbound send` 相同的预览、审批与放行流程发出；外部服务在受控级别下同样需要 `--approve`。模型回复里提出的请求只记为待确认的提议，不会自动发送；它给出的分析记为来源为 AI 的 Observation，需要人工提升才会成为 Finding。`approve` 把提议交给重放发送，按 `active_scan` 授权判定，范围外的请求被拦截并记录，提议记为失败；每条提议只能批准或驳回一次。执行结果会在下一轮带给模型。提问、流量和以往提议里出现的 URL 会先在本地按 `active_scan` 判定是否在范围内，结果随问题一起发给模型，避免模型因主机名被脱敏而误判范围；真正发送时仍会重新判定。设计说明见 [ADR 0010](docs/adr/0010-copilot-agent-loop.md)。

**9. Web 界面**

```sh
tandemsec web                 # 在 127.0.0.1:8898 启动并打开浏览器
tandemsec web --port 0 --no-open   # 自动选端口，只打印链接
```

终端里打印的链接带本次运行的访问令牌，不要分享；程序退出后令牌失效。界面可以浏览流量、Observation、Finding、授权规则、资产和审计日志校验结果，并可以提升或驳回 Observation、修改 Finding 状态（都需要填写理由）、重放流量（仍按授权范围检查）。授权规则、外发设置和 Copilot 在界面里不能修改，仍用命令行。设计说明见 [ADR 0012](docs/adr/0012-web-interface.md)。

**10. 项目结束后释放空间**

```sh
tandemsec project archive -p demo --reason "测试结束"          # 归档后项目只读
tandemsec project purge-bodies -p demo --reason "报告已交付"   # 删除流量正文
```

清除只对已归档项目生效。请求与响应的方法、URL、头和状态码保留；被 `confirmed`、`fixed`、`pending_retest` 漏洞引用的流量正文也保留，其余正文删除后无法恢复，需要完整流量时请先备份项目目录。需要继续写入时用 `project reactivate` 恢复。

## 从源码构建

需要 Rust 1.89 或更高版本。

```sh
cargo build --release -p tandemsec
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

| 目录 | 内容 |
|---|---|
| `crates/tandemsec` | 命令行、终端界面与本地 Web 界面 |
| `crates/tandem-project` | 项目数据、授权判定、流量与工具结果导入、审计日志 |
| `crates/tandem-proxy` | 录制用 HTTPS 代理与重放 |
| `crates/tandem-model` | 模型客户端（只发送外发网关放行的内容） |
| `crates/tandem-report` / `crates/tandem-docx` | 报告数据与 DOCX 模板渲染 |
| `docs/adr` | 架构决策记录 |

第三方依赖及许可见 [LICENSES.md](LICENSES.md)。
