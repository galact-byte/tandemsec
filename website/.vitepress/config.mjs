import { defineConfig } from 'vitepress'

export default defineConfig({
  lang: 'zh-CN',
  title: 'tandemsec',
  description: '本地运行的人机协同安全测试工作台：按授权范围抓包与重放，汇集扫描器与代码审计线索，人工确认漏洞并导出报告。',
  cleanUrls: true,
  // GitHub Pages 项目站点部署在 /tandemsec/ 子路径下
  base: '/tandemsec/',
  head: [
    ['link', { rel: 'icon', href: '/tandemsec/images/logo.png', type: 'image/png' }],
  ],
  themeConfig: {
    logo: '/images/logo.png',
    siteTitle: 'tandemsec',
    nav: [
      { text: '使用指南', link: '/guide/', activeMatch: '/guide/' },
      { text: '10 分钟上手', link: '/guide/first-report' },
      { text: '命令行速查', link: '/reference/cli', activeMatch: '/reference/' },
      {
        text: '下载 v0.2.0',
        items: [
          { text: '安装说明与运行条件', link: '/guide/install' },
          { text: 'Windows x86-64 (ZIP)', link: 'https://github.com/galact-byte/tandemsec/releases/download/v0.2.0/tandemsec-v0.2.0-windows-x64.zip' },
          { text: 'macOS Apple Silicon (tar.gz)', link: 'https://github.com/galact-byte/tandemsec/releases/download/v0.2.0/tandemsec-v0.2.0-macos-arm64.tar.gz' },
          { text: 'Linux x86-64 (tar.gz)', link: 'https://github.com/galact-byte/tandemsec/releases/download/v0.2.0/tandemsec-v0.2.0-linux-x64.tar.gz' },
          { text: 'GitHub 所有发布版本', link: 'https://github.com/galact-byte/tandemsec/releases' },
        ],
      },
    ],
    sidebar: {
      '/guide/': [
        {
          text: '快速上手',
          items: [
            { text: '这是什么', link: '/guide/' },
            { text: '下载与启动', link: '/guide/install' },
            { text: '10 分钟导出第一份报告', link: '/guide/first-report' },
            { text: '理解核心概念', link: '/guide/concepts' },
          ],
        },
        {
          text: '按需进阶',
          items: [
            { text: '抓包、证书与重放', link: '/guide/proxy' },
            { text: '接入外部扫描器', link: '/guide/scanners' },
            { text: '白盒代码审计', link: '/guide/whitebox' },
            { text: 'AI 辅助与外发边界', link: '/guide/ai-outbound' },
            { text: '用自己的 Word 模板出报', link: '/guide/report-template' },
          ],
        },
        {
          text: '维护与排查',
          items: [
            { text: '升级、备份与清理', link: '/guide/upgrade' },
            { text: '常见问题', link: '/guide/faq' },
            { text: '从源码构建与许可', link: '/guide/build' },
          ],
        },
      ],
      '/reference/': [
        {
          text: '参考',
          items: [
            { text: '命令行速查', link: '/reference/cli' },
            { text: '返回使用指南', link: '/guide/' },
          ],
        },
      ],
    },
    socialLinks: [
      { icon: 'github', link: 'https://github.com/galact-byte/tandemsec' },
    ],
    search: {
      provider: 'local',
      options: {
        translations: {
          button: {
            buttonText: '搜索文档',
            buttonAriaLabel: '搜索文档',
          },
          modal: {
            noResultsText: '没有找到相关内容',
            resetButtonTitle: '清空关键词',
            displayDetails: '显示详细列表',
            footer: {
              selectText: '选择',
              navigateText: '切换',
              closeText: '关闭',
            },
          },
        },
      },
    },
    outline: {
      level: [2, 3],
      label: '本页内容',
    },
    docFooter: {
      prev: '上一页',
      next: '下一页',
    },
    darkModeSwitchLabel: '外观',
    lightModeSwitchTitle: '切换到浅色模式',
    darkModeSwitchTitle: '切换到深色模式',
    sidebarMenuLabel: '目录',
    returnToTopLabel: '回到顶部',
    langMenuLabel: '切换语言',
    footer: {
      message: '请仅用于已获得明确授权的安全测试。数据保存在本机，不含账号与遥测。',
      copyright: '基于 Apache License 2.0 许可发布 · tandemsec',
    },
  },
})
