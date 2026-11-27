# 报告模板字段

报告模板是用户自己在 Word 里排好版的 `.docx`，在需要填数据的位置写占位符。tandemsec 只填数据，不改模板里的字体、样式、页眉页脚和其它内容。实现见 `crates/tandem-report`（数据）与 `crates/tandem-docx`（渲染）。

## 占位符语法

| 写法 | 作用 |
|---|---|
| `{{path}}` | 填入文本。`path` 用点分隔，如 `project.name`；值里的换行会变成 Word 换行；空值填空。 |
| `{{%path}}` | 插入图片。必须单独占一个段落，图片按页面正文宽度缩放。 |
| `{{#each path}}` … `{{/each}}` | 对列表逐项重复。各占一段时重复中间的段落；起止标签放在表格不同单元格时重复所跨的表格行。循环内直接写当前项的字段名，如 `{{title}}`；`{{this}}` 是当前项本身，`{{@index}}` 是从 0 开始的序号。 |
| `{{#if path}}` … `{{/if}}` | 值非空时才保留中间内容。空字符串、`0`、空列表与空值都算空。 |

写错字段名（例如 `{{project.owner}}`）时渲染会失败，并列出所有出错的占位符，不会悄悄留空。下表中的字段总是存在，没有值时为空值，可以放心引用。

## 顶层字段

| 字段 | 说明 |
|---|---|
| `report_date` | 生成报告时指定的日期文本 |
| `project.id` | 项目编号 |
| `project.name` | 项目名称 |
| `project.scenario` | 场景代码：`pentest` / `src` / `whitebox` / `research` |
| `project.scenario_label` | 场景中文名：渗透测试 / SRC 安全研究 / 白盒代码审计 / 安全研究 |
| `summary.total` | 报告中的漏洞总数 |
| `summary.critical` `summary.high` `summary.medium` `summary.low` `summary.info` | 各等级漏洞数 |
| `findings` | 漏洞列表，见下节 |

## 漏洞（`findings` 的每一项）

报告只收录人工处理过的漏洞，状态为“已确认”“已修复”“待重新验证”三种；待分析、待复核、误报、不适用和证据不足的条目不进报告。列表按等级从高到低排列，同等级按创建时间排列。

| 字段 | 说明 |
|---|---|
| `no` | 报告内序号，从 1 开始 |
| `id` | 漏洞编号 |
| `title` | 标题 |
| `severity` / `severity_label` | 等级代码（`critical` / `high` / `medium` / `low` / `info`）与中文名（严重 / 高危 / 中危 / 低危 / 信息） |
| `status` / `status_label` | 状态代码（`confirmed` / `fixed` / `pending_retest`）与中文名（已确认 / 已修复 / 待重新验证） |
| `vuln_class` | 漏洞类别，如 `CWE-89` |
| `asset` | 所属资产的值（域名、主机等），未关联资产时为空 |
| `url` `method` `parameter` | 漏洞位置；非 HTTP 漏洞为空 |
| `description` | 描述 |
| `remediation` | 修复建议 |
| `evidence` | 证据列表，见下节 |

## 证据（`evidence` 的每一项）

| 字段 | 说明 |
|---|---|
| `no` | 该漏洞内的证据序号，从 1 开始 |
| `kind` | 证据类型：`http_exchange` / `screenshot` / `tool_output` / `file` 等 |
| `caption` | 证据说明 |
| `image` | 截图，用 `{{%image}}` 插入；非截图证据为空。只支持 PNG 与 JPEG，其它格式在 `text` 中给出提示 |
| `request` | HTTP 证据的请求原文：请求行、请求头与正文 |
| `response` | HTTP 证据的响应原文：状态行、响应头与正文；请求失败时为失败原因 |
| `text` | 工具输出、文件等其它证据的文本内容 |

正文和文本最多显示前 4096 字节，超出部分以“[已截断，共 N 字节]”标注；二进制内容只显示“[二进制内容，N 字节]”。完整内容保留在项目数据中。

## 示例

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

上例每一行都是 Word 里的一个独立段落。

## 从样例报告生成模板

`tandemsec report learn` 把一份填好内容的报告交给模型，换成上面的占位符，写成草稿模板；检查无误后用 `tandemsec report accept` 确认。用法见 README 第 5 步，设计与限制见 [ADR 0013](adr/0013-report-template-learning.md)。

- 草稿标记保存在 Word 自定义文档属性 `tandemsec.template`（值为 `draft`）。确认后该属性被删除；自己写的模板没有这个属性，不受影响。
- 检查时重点看：固定说明有没有被误换成字段，没有对应字段的内容有没有被硬套成别的字段（例如“测试范围”目前没有字段，模型可能填成 `{{project.scenario}}`，应改回固定文字），每个漏洞的字段是否都在 `{{#each findings}}` 之内，其余样例漏洞是否已删除。在 Word 里修改后再执行 `report accept`，它会再试渲染一次，字段或标签写错会报错。
- 文本框、页眉页脚不会发给模型，里面的项目名称等需要自己替换。
