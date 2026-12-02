# AI 辅助与外发边界

tandemsec 支持接入本地模型（如 Ollama）或外部云端模型（OpenAI 兼容接口、Anthropic 接口）来协助分析流量、研判源码线索并提出下一步测试建议。不使用 AI 时，工作台的所有核心功能照常可用。

## 先设好安全边界：外发级别与预算

在工作台左侧栏的 **Copilot** 页可以直接管理外发策略、模型服务、API Key 与会话；下面是对应的核心机制与命令行操作。

### 1. 选择外发级别

```sh
tandemsec outbound status -p demo          # 查看当前外发级别、AI 自主级别、字节上限与预算
tandemsec outbound level -p demo strict    # 严格：不向外部服务发送任何项目数据
```

- **本地服务（`--locality local`）**：只允许 `127.0.0.1` 等本机回环地址，正文不离开本机，不做脱敏替换。
- **外部服务（`--locality external`）**：强制使用 `https://`，发送前先做可逆脱敏（密钥、IP、目标域名等替换为占位符），受控级别下每次发送都必须先预览并由人工批准。
- 调高外发级别、调高字节上限、调高/取消预算或下调单价，都必须附 `--reason` 写入审计日志。

### 2. 添加模型服务与安全保存 API Key

```sh
# 接入本机 Ollama
tandemsec outbound service add -p demo local-model http://127.0.0.1:11434 \
  --locality local --protocol ollama

# 接入外部 OpenAI 兼容或 Anthropic 服务
tandemsec outbound service add -p demo cloud https://api.openai.com/v1 \
  --locality external --protocol openai

# 从标准输入安全存入 API Key（输入不回显，不落进 shell 历史）
tandemsec outbound service set-key -p demo cloud
```

::: tip API Key 存在哪里？
API Key 不会写进项目数据库、配置文件或审计日志，而是直接存入操作系统凭据库（Windows 凭据管理器 / macOS 钥匙串 / Linux Secret Service）。如果系统凭据库不可用（例如无桌面环境的 Linux 服务器），程序会直接报错，**不会退回明文保存**。
:::

### 3. 设置单价与费用预算（可选，推荐给外部模型开启）

```sh
# 登记每百万 token 的输入 / 输出单价（自行统一币种）
tandemsec outbound price set -p demo --service cloud --model m-1 --input 2.5 --output 10

# 设置项目费用上限（none 表示不设）
tandemsec outbound budget -p demo 20

# 查看已用 token 与费用统计
tandemsec outbound usage -p demo
```

设了预算之后，已花费达到上限时发往已定价模型的请求会被拒绝；外部模型未登记单价时也会被拒绝（避免无法核算费用），本地模型不受限制。

## Copilot 模式：AI 提议，你点确认

先开启 `copilot` 自主级别：

```sh
tandemsec project autonomy -p demo copilot
```

随后在工作台 **Copilot** 页（或命令行）围绕某条流量、某条观察结果或某段代码提问：

```sh
# 围绕某条流量提问
tandemsec agent ask -p demo --service local-model --model m-1 --exchange <流量id> "这个接口可能有什么问题？"

# 围绕某条扫描结果提问（自动附带命中的源码位置）
tandemsec agent ask -p demo --service local-model --model m-1 --observation <原始结果id> "这条扫描结果是误报吗？"

# 手动指定要附上的代码片段
tandemsec agent ask -p demo --service local-model --model m-1 --code <仓库id>:src/app.py:42 "这个函数有注入风险吗？"
```

发送外部请求时，工作台会先展示**脱敏预览**，确认无误再放行；回复里的占位符只在本机还原后显示。

- 模型给出的分析只会记为来源为 AI 的 **观察结果**，需要人工审核后才会转为发现。
- 模型提出的下一步 HTTP 请求只落为 **待确认提议**，不会自动发包。你可以查看详情后决定批准或驳回：

```sh
tandemsec agent approve -p demo <提议id>
tandemsec agent reject -p demo <提议id> --reason "不需要"
```

- 批准提议后，请求仍会重新过一遍本地 `active_scan` 授权判定；超出范围的请求会被直接拦截。
- 如果模型在回复里表示想看更多源码，程序只做展示并给出下一轮可用的 `--code` 参数，**绝不会自动读取或外发额外代码**。

## Autonomous 模式：有上限的自动执行与急停

在授权清晰的靶场或测试环境里，如果需要 AI 在严格限额内连续推进，可以把项目切到 `autonomous`（必须附 `--reason` 写入审计日志）：

```sh
tandemsec project autonomy -p demo autonomous --reason "本机靶场环境，允许自动执行"
tandemsec agent run -p demo --service local-model --model m-1 \
  --max-turns 10 --max-requests 20 --max-minutes 30 \
  "枚举 /api 下的接口并检查未授权访问"
```

自动执行只是替人点击「批准提议」，**其余安全闸门全部照旧**。一旦出现以下任一情况，任务会立刻暂停等人处理：请求越出授权范围、外部模型调用需要人工放行、模型要求查看源码、达到轮数/请求数/时间上限或预算不足。

随时可以在另一个终端接管或紧急停止：

```sh
tandemsec agent takeover -p demo <任务id>   # 下一步之前暂停，转回人工审批
tandemsec agent stop -p demo                # 紧急停止本项目所有运行中与暂停中的任务
```

## 重要：备份项目时别忘了脱敏映射密钥

占位符与原值的对应关系存在本机项目库里，但用每个项目独立的密钥加密，该密钥存放在系统凭据库中、不写进项目目录。如果你要把项目备份或迁移到另一台电脑，请同步导出并妥善保管恢复文本：

```sh
tandemsec outbound redaction export -p demo
# 在新机器恢复项目后导入：
tandemsec outbound redaction import -p demo
```

## 进阶：资产检索与 OOB 回连

FOFA、Hunter、Quake 这类资产检索服务，以及 Interactsh（用来接收目标的回连，判断盲注类漏洞）这类第三方服务，也走同一个外发网关：每次发出前都会先给你看脱敏后的预览，由你逐次批准，不会自动翻页或重试。搜到的主机不会因此自动获得扫描授权，API Key 同样存在系统凭据存储中。

这部分功能从 v0.2.0 起随发布包提供，默认关闭，目前只能在命令行里使用，工作台页面没有入口，也还没有用真实的公网服务完整测试过，请当作试验功能看待。命令写法见仓库里的 [使用说明](https://github.com/galact-byte/tandemsec/blob/main/docs/usage.md)。
