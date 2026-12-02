---
layout: home

hero:
  name: tandemsec
  text: 本地运行的人机协同安全测试工作台
  tagline: 按授权范围抓包与重放，集中整理扫描线索、源码定位与证据，用自己的 Word 模板生成交付报告。
  image:
    src: /images/logo.png
    alt: tandemsec 标志
  actions:
    - theme: brand
      text: 下载 Windows 版
      link: https://github.com/galact-byte/tandemsec/releases/download/v0.2.0/tandemsec-v0.2.0-windows-x64.zip
    - theme: alt
      text: 10 分钟上手
      link: /guide/first-report
    - theme: alt
      text: 这是什么
      link: /guide/
    - theme: alt
      text: 命令行速查
      link: /reference/cli

features:
  - title: 授权范围先行
    details: 每个项目先定义允许与拒绝的域名、主机、网段和路径。代理、重放、扫描器与 AI 提议统一走本地判定，默认拒绝且拒绝优先。
  - title: 线索与漏洞分层
    details: 抓包、工具导入、代码扫描和 AI 分析只记为「观察结果」。只有人工审核后才会转为「发现」，手工修改过的字段不会被重扫覆盖。
  - title: 抓包、扫描与源码同处管理
    details: 内置本地 HTTPS 代理与重放，支持接入 nuclei、httpx、nmap、Opengrep、Gitleaks 等外部工具，把证据全部归档在同一项目目录下。
  - title: AI 是副驾驶，外发有闸门
    details: 可接本地 Ollama 或外部模型。发往外部的内容先做可逆脱敏、预览与审批，受字节与预算上限约束；严格级别下数据不离开本机。
  - title: 复用自己的 Word 模板
    details: 既可零配置导出单文件 HTML 报告，也可在自己的 DOCX 模板里写入占位符直接渲染，还支持从旧报告学习草稿模板。
  - title: 纯本地运行，留痕可校验
    details: 提供桌面窗口、本地 Web 界面与终端界面，共用同一份本地数据，无账号、云同步或遥测；所有关键操作记入带哈希链的审计日志。
---

<div class="ts-home-section">

## 界面截图

<p class="ts-home-lead">桌面窗口、本地 Web 界面与终端界面共用同一份项目数据，支持浅色和深色主题切换。点击任意截图可查看原图。</p>

<div class="ts-shots">
  <figure class="ts-shot">
    <a href="./images/workbench.png" target="_blank" rel="noopener">
      <img src="/images/workbench.png" width="1360" height="840" alt="工作台总览：待处理线索、风险分布与授权规则">
    </a>
    <figcaption><strong>工作台总览</strong>：在同一页查看待处理线索、风险分布与当前授权范围。</figcaption>
  </figure>
  <figure class="ts-shot">
    <a href="./images/traffic.png" target="_blank" rel="noopener">
      <img src="/images/traffic.png" width="1360" height="840" alt="HTTP 流量历史与原始请求响应报文检视器（深色主题）">
    </a>
    <figcaption><strong>HTTP 流量与重放（深色主题）</strong>：按范围筛选请求，查看 Raw 报文并一键重放。</figcaption>
  </figure>
  <figure class="ts-shot">
    <a href="./images/code-scan.png" target="_blank" rel="noopener">
      <img src="/images/code-scan.png" width="1360" height="840" alt="白盒代码扫描结果与源码文件行号定位">
    </a>
    <figcaption><strong>白盒代码定位</strong>：关联只读源码快照，直接定位扫描线索对应的文件与行号。</figcaption>
  </figure>
  <figure class="ts-shot report-shot">
    <a href="./images/report.png" target="_blank" rel="noopener">
      <img src="/images/report.png" width="980" height="585" alt="由 DOCX 模板生成的 Word 安全测试报告示例">
    </a>
    <figcaption><strong>Word 模板报告</strong>：保留原有版式，只把已确认的发现与证据填入占位符。</figcaption>
  </figure>
</div>

<p class="ts-shot-note">说明：以上工作台截图采自 v0.1.1 本机演示靶场，当前正式版为 v0.2.0，界面已补充项目管理、代理启停与白盒操作入口。Windows 版已经过实机验证；macOS 与 Linux 版目前仅有 CI 构建与自动化测试结果。</p>

</div>
