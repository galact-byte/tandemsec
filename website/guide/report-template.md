# 用自己的 Word 模板出报

tandemsec 提供两种报告输出方式：

1. **内置 HTML 报告**：零配置，导出单文件 `.html`，图片直接内嵌、不含外部脚本，用浏览器就能打开核对。
2. **自定义 Word（`.docx`）报告**：保留你在 Word 里排好的封面、字体、样式和页眉页脚，只在需要填数据的地方写入占位符，由程序把数据填进去。

<figure class="ts-doc-shot">
  <img src="/images/report.png" width="980" height="585" alt="由 DOCX 模板生成的 Word 安全测试报告示例">
  <figcaption>使用自有 Word 模板生成的报告示例，版式与风格完全沿用模板本身。</figcaption>
</figure>

::: info 哪些漏洞会进报告？
报告只收录人工确认过的发现，状态为 **已确认**（`confirmed`）、**已修复**（`fixed`）和 **待重新验证**（`pending_retest`），按严重度从高到低排序。未确认的观察结果、误报和待分析条目不会混进正式报告。
:::

## 生成报告的两种入口

- **在工作台里**：进入左侧栏 **报告** 页，选择「导出内置 HTML 报告」或上传自己的 `.docx` 模板生成 Word 报告。
- **在命令行里**：

```sh
# 导出内置单文件 HTML
tandemsec report -p demo --out 报告.html

# 按自有 Word 模板导出 DOCX
tandemsec report -p demo --template 模板.docx --out 报告.docx
```

## 占位符语法速查

| 语法 | 作用 |
|---|---|
| <code v-pre>{{path}}</code> | 填入文本（如 <code v-pre>{{project.name}}</code>），值里的换行会自动转为 Word 换行，空值填空 |
| <code v-pre>{{%path}}</code> | 插入图片，必须单独占一个段落，图片按页面正文宽度等比缩放 |
| <code v-pre>{{#each path}}</code> ... <code v-pre>{{/each}}</code> | 遍历列表；起止标签各占一段时重复中间段落，放在表格不同单元格时重复所跨表格行 |
| <code v-pre>{{#if path}}</code> ... <code v-pre>{{/if}}</code> | 值非空时才保留中间内容（空字符串、`0`、空列表和空值都算空） |

如果模板里写错了字段名（例如误写成 <code v-pre>{{project.owner}}</code>），渲染会直接报错并列出所有写错的占位符，不会悄悄留空交付出去。

## 常用字段速查

### 顶层字段

| 字段 | 说明 |
|---|---|
| `report_date` | 生成报告时指定的日期文本 |
| `project.id` / `project.name` | 项目编号 / 项目名称 |
| `project.scenario` / `project.scenario_label` | 场景代码与中文名（渗透测试 / SRC 安全研究 / 白盒代码审计 / 安全研究） |
| `summary.total` | 报告中的漏洞总数 |
| `summary.critical` `high` `medium` `low` `info` | 各严重等级的漏洞数量 |
| `findings` | 漏洞列表 |

### 漏洞字段（在 <code v-pre>{{#each findings}}</code> 内使用）

| 字段 | 说明 |
|---|---|
| `no` / `id` | 报告内序号（从 1 开始） / 漏洞编号 |
| `title` | 漏洞标题 |
| `severity` / `severity_label` | 等级代码与中文名（严重 / 高危 / 中危 / 低危 / 信息） |
| `status` / `status_label` | 状态代码与中文名（已确认 / 已修复 / 待重新验证） |
| `vuln_class` | 漏洞类别（如 `CWE-89`） |
| `asset` | 所属资产（域名、主机等） |
| `url` / `method` / `parameter` | 漏洞位置（非 HTTP 漏洞为空） |
| `description` / `remediation` | 漏洞描述 / 修复建议 |
| `evidence` | 证据列表 |

### 证据字段（在 <code v-pre>{{#each evidence}}</code> 内使用）

| 字段 | 说明 |
|---|---|
| `no` / `kind` / `caption` | 证据序号 / 类型（`http_exchange`、`screenshot`、`tool_output`、`file` 等） / 说明 |
| `image` | 截图字段，用 <code v-pre>{{%image}}</code> 单独占一段插入（仅支持 PNG 与 JPEG） |
| `request` / `response` | HTTP 证据的原始请求与原始响应 |
| `text` | 工具输出或文件类证据文本 |

单条文本和报文正文在报告里最多显示前 4096 字节，超出部分会标注 `[已截断，共 N 字节]`，二进制内容标注 `[二进制内容，N 字节]`，完整内容仍保留在项目数据中。

## 最小模板示例

在 Word 里按下面结构排版（每一行是一个独立段落）就能直接用：

```text
{{project.name}} 安全测试报告（{{report_date}}）
共发现 {{summary.total}} 个问题，其中高危 {{summary.high}} 个。

{{#each findings}}
{{no}}. {{title}}（{{severity_label}}）
位置：{{method}} {{url}}  参数：{{parameter}}
{{description}}
修复建议：{{remediation}}
{{#each evidence}}
证据 {{no}}：{{caption}}
{{#if image}}
{{%image}}
{{/if}}
{{request}}
{{response}}
{{text}}
{{/each}}
{{/each}}
```

## 进阶：让 AI 从一份旧报告生成模板草稿

如果手头只有以前写好的一份客户 Word 报告，不想从零手动改占位符，可以让模型先生成一份模板草稿（需先配置模型服务，同样经过脱敏预览与放行）：

```sh
# 1. 先预览将要发出的内容与外发判定（不实际发送）
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx \
  --service cloud --model m-1 --preview

# 2. 核对无误后放行生成草稿
tandemsec report learn -p demo --sample 旧报告.docx --out 模板.docx \
  --service cloud --model m-1 --approve "已核对预览"
```

::: warning 草稿必须人工检查并转正后才能出报
模型生成的模板会带上草稿标记，不能直接用来出正式报告。请先用 Word 打开 `模板.docx` 检查：
- 固定说明有没有被误替换成占位符；
- 文本框、页眉和页脚不会发给模型，里面的项目名称需自己检查替换；
- 确认循环位置和多余的样例漏洞已清理干净。

改完保存后，运行下面的命令完成试渲染并转正：

```sh
tandemsec report accept 模板.docx
```
:::
