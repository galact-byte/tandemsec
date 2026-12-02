# 白盒代码审计

tandemsec 支持把源代码以**只读快照**的形式导入项目，结合本地静态分析、密钥检测和代码结构提取，把代码线索和黑盒发现放在同一个工作台里统一分诊和出报。

<figure class="ts-doc-shot">
  <img src="/images/code-scan.png" width="1360" height="840" alt="白盒代码扫描界面，展示严重度筛选、问题列表与源码文件行号定位">
  <figcaption>白盒代码扫描页：按严重度筛选扫描结果，直接查看命中的文件、行号与代码上下文。</figcaption>
</figure>

## 准备工作

白盒扫描工具不随 tandemsec 附带，按需提前安装到 PATH（或在命令中指定路径）：

- 静态规则扫描：[Opengrep](https://github.com/opengrep/opengrep)（不内置 Semgrep 官方规则，需自备本地规则文件或目录）
- 密钥检测：[Gitleaks](https://github.com/gitleaks/gitleaks)
- 如果你已经用其他静态分析工具生成了 **SARIF 2.1.0** 文件，可以直接导入，不需要再装 Opengrep。

## 基本操作流程

工作台左侧栏的 **白盒代码** 页已覆盖导入快照、运行 Opengrep/Gitleaks、导入 SARIF 和浏览符号大纲；下面是对应的命令行用法：

```sh
# 1. 导入代码只读快照（自动跳过 .git 与符号链接）
tandemsec repo import -p demo ./shop-src --commit 3f2a9c1

# 2. 查看项目内的代码快照
tandemsec repo list -p demo

# 3. 运行 Opengrep 扫描（--config 仅接受本地规则文件或目录，不联网拉取）
tandemsec repo scan -p demo --config ./rules <仓库编号>

# 或直接导入已有的 SARIF 2.1.0 文件
tandemsec repo sarif -p demo <仓库编号> result.sarif

# 4. 运行 Gitleaks 查找硬编码密钥
tandemsec repo secrets -p demo <仓库编号>

# 5. 查看文件内的类、方法、函数大纲（支持 Java / Python / JavaScript）
tandemsec repo outline -p demo <仓库编号> --file src/app.py

# 6. 提取第 42 行所在的函数或附近代码片段
tandemsec repo snippet -p demo <仓库编号> src/app.py 42
```

工具不在 PATH 里时，可通过 `--opengrep <路径>` 或 `--gitleaks <路径>` 指定可执行文件。

## 扫描结果与密钥保护

- **结果落为观察结果**：Opengrep、SARIF 与 Gitleaks 的结果都会落为「观察结果」，并关联到快照里的仓库编号、文件路径与行号。人工核实后再「转为发现」。
- **密钥自动登记脱敏**：`repo secrets` 检出的密钥会被登记为脱敏对象，项目记录中只保留占位符。后续即使在允许外发的项目里把代码片段发给外部模型，这些密钥值也会被自动替换为占位符。

## 白盒数据为什么默认不出本机

源码的敏感性不只在于硬编码密码，还体现在业务逻辑、接口结构和核心算法上，单纯做文本替换无法完全消除泄露风险。因此 tandemsec 为白盒审计制定了四条硬边界：

1. **白盒项目默认外发级别为「严格（strict）」**：在该级别下禁止向任何外部模型发送源码、源码摘要或漏洞信息，只允许本地分析或接入本机回环地址的本地模型（如 Ollama），支持完全离线使用。
2. **源码只读**：原始目录不会被修改，工作台仅读取项目内的只读快照。
3. **按函数粒度最小化上下文**：即使项目改为了「受控」外发，也不默认整库或整文件外发，只按需要提取相关函数片段，并经过脱敏、预览和人工审批。
4. **防提示词注入**：源码里的注释、字符串常量和提交信息都会被包裹在不可信数据区里，模型无法因为代码里藏了指令就自动读取更多文件或改变外发级别。

完整设计原则可查阅仓库中的 [白盒代码审计数据保护方案](https://github.com/galact-byte/tandemsec/blob/main/docs/whitebox-data-protection.md)。
