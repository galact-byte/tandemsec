# 命令行速查

这里整理了常用命令行入口，适合习惯在终端操作或编写自动化脚本的用户。每条命令都支持 `--help` 查看完整参数；Windows PowerShell 下请将 `tandemsec` 写作 `.\tandemsec.exe`。

`-p <项目>` 可填项目名称或项目编号；数据目录默认在程序同目录的 `tandemsec-data`，可用 `--data <目录>` 或环境变量 `TANDEMSEC_DATA` 覆盖。

## 界面启动

```sh
tandemsec                           # 打开终端界面（TUI）
tandemsec web                       # 在 127.0.0.1:8898 启动本地 Web 工作台并打开浏览器
tandemsec web --port 0 --no-open    # 自动选空闲端口，只打印带令牌的访问链接
```

## 项目、授权范围与资产

```sh
tandemsec project new demo
tandemsec project usage -p demo
tandemsec project archive -p demo --reason "测试结束"
tandemsec project purge-bodies -p demo --reason "报告已交付"
tandemsec project reactivate -p demo

tandemsec rule add -p demo allow domain example.com
tandemsec rule add -p demo deny url_prefix https://example.com/admin
tandemsec asset add -p demo domain example.com

tandemsec audit -p demo             # 校验审计日志哈希链完整性
```

## 代理抓包、重放与 HAR

```sh
tandemsec ca                        # 查看本地根证书位置与信任步骤
tandemsec proxy -p demo             # 启动 127.0.0.1:8899 代理（加 --block 拦截范围外请求）
tandemsec history -p demo --url login --in-scope
tandemsec show -p demo <流量编号>
tandemsec replay -p demo <流量编号>
tandemsec import -p demo har traffic.har

# Android 模拟器（root，Android 7-13）
tandemsec android setup --adb "<adb路径>" --device 127.0.0.1:16416
tandemsec android restore --adb "<adb路径>" --device 127.0.0.1:16416
```

## 外部扫描器运行与导入

```sh
# 导入已有输出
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

# 直接运行扫描器（均先做本地授权判定）
tandemsec scan -p demo nuclei https://app.example.com/ --template ./my-templates
tandemsec scan -p demo httpx https://app.example.com/ --bin D:/tools/httpx.exe
# dddd-next 直接启动需 v0.2.0 及以上版本与配套扫描器，更早的版本只能导入
tandemsec scan -p demo dddd-next https://app.example.com/ --bin D:/tools/dddd.exe
tandemsec scan -p demo nmap 192.0.2.10 --ports 80,443,8000-8100
```

`dddd-next` 默认只运行 HTTP 指纹识别与路径探测，需要支持 `-no-fallback-scheme` 的配套构建，原版 0.1.53 成品不能直接使用。另有一个新手不用开的进阶模式，说明和版本要求见[接入外部扫描器](../guide/scanners#使用-dddd-next-前先确认版本)。

## 白盒代码快照与分析

```sh
tandemsec repo import -p demo ./shop-src --commit 3f2a9c1
tandemsec repo list -p demo
tandemsec repo scan -p demo --config ./rules <仓库编号>
tandemsec repo sarif -p demo <仓库编号> result.sarif
tandemsec repo secrets -p demo <仓库编号>
tandemsec repo outline -p demo <仓库编号> --file src/app.py
tandemsec repo snippet -p demo <仓库编号> src/app.py 42
```

## 观察结果、发现与报告

```sh
tandemsec obs list -p demo
tandemsec obs add -p demo --title "q 参数反射型 XSS" --vuln-class xss \
  --url https://example.com/search --param q --severity medium \
  --exchange <流量编号> --screenshot poc.png
tandemsec obs promote -p demo --reason "已手工复现" <原始结果编号>

tandemsec finding set -p demo <漏洞编号> remediation "对输出做 HTML 编码"
tandemsec finding status -p demo --reason "复测确认" <漏洞编号> confirmed

tandemsec report -p demo --out 报告.html
tandemsec report -p demo --template 模板.docx --out 报告.docx

# 从旧报告学习 Word 模板草稿并转正
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx --service cloud --model m-1 --preview
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx --service cloud --model m-1 --approve "已核对预览"
tandemsec report accept 模板.docx
```

## 外发网关、模型服务与 Agent

```sh
tandemsec outbound status -p demo
tandemsec outbound level -p demo strict
tandemsec outbound service add -p demo local-model http://127.0.0.1:11434 --locality local --protocol ollama
tandemsec outbound service add -p demo cloud https://api.openai.com/v1 --locality external --protocol openai
tandemsec outbound service set-key -p demo cloud
tandemsec outbound price set -p demo --service cloud --model m-1 --input 2.5 --output 10
tandemsec outbound budget -p demo 20
tandemsec outbound usage -p demo
tandemsec outbound log -p demo
tandemsec outbound redaction export -p demo
tandemsec outbound redaction import -p demo

tandemsec project autonomy -p demo copilot
tandemsec agent ask -p demo --service local-model --model m-1 --exchange <流量id> "这个接口可能有什么问题？"
tandemsec agent list -p demo
tandemsec agent show -p demo <会话id>
tandemsec agent approve -p demo <提议id>
tandemsec agent reject -p demo <提议id> --reason "不需要"

# 有上限自动执行与急停
tandemsec project autonomy -p demo autonomous --reason "靶场环境，允许自动执行"
tandemsec agent run -p demo --service local-model --model m-1 --max-turns 10 --max-requests 20 --max-minutes 30 "目标任务"
tandemsec agent runs -p demo
tandemsec agent takeover -p demo <任务id>
tandemsec agent resume -p demo <任务id>
tandemsec agent stop -p demo
```
