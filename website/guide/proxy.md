# 抓包、证书与重放

当你需要在测试浏览器或 Android 模拟器里拦截 HTTP/HTTPS 流量、查看原始报文并重放请求时，再开启内置代理。

<figure class="ts-doc-shot">
  <img src="/images/traffic.png" width="1360" height="840" alt="HTTP 流量页，左侧展示请求列表与范围标记，右侧为 Raw Request 和 Response 报文检视器">
  <figcaption>流量页（深色主题）：支持按 URL、范围内/外、来源筛选，右侧可直接复制报文或发起重放。</figcaption>
</figure>

## 第 1 步：先添加授权范围

在开启代理前，先到工作台 **授权范围** 页（或用命令行）把获准测试的目标加进 `allow` 规则：

```sh
tandemsec rule add -p demo allow domain example.com
tandemsec rule add -p demo deny url_prefix https://example.com/admin
```

- 范围外的请求默认仍会正常转发，但在列表里标记为「范围外」，方便你过滤掉浏览器杂音。
- 如果希望范围外的请求直接被拦下（返回 403），命令行启动代理时加上 `--block`。
- 图片、字体、音视频等静态资源只记录元数据，不保存正文，避免项目体积迅速膨胀。

## 第 2 步：启动本机代理

有两种方式，二选一即可：

- **在工作台里启动**：进入左侧栏 **流量** 页，点击启动本机代理（只监听 `127.0.0.1`），并可直接下载本地根证书。
- **在命令行启动**：另开一个终端运行：

```sh
tandemsec proxy -p demo
```

默认监听 `127.0.0.1:8899`，按 `Ctrl+C` 停止。

## 第 3 步：配置浏览器与 HTTPS 根证书

把测试浏览器的 HTTP/HTTPS 代理指向 `127.0.0.1:8899`（建议单独开一个测试用浏览器配置，避免把日常上网流量混进项目）。

如果只抓明文 HTTP，设好代理就能看到流量；要抓 HTTPS，需要信任 tandemsec 生成的本地根证书：

1. 在工作台 **流量** 页下载 CA 证书，或在终端运行 `tandemsec ca` 查看证书路径和具体导入步骤。
2. Windows 上可按 `tandemsec ca` 给出的命令导入当前用户的受信任根（`certutil -user -addstore Root ...`），测试结束后同样按提示删除即可。
3. 也可以把证书直接导入测试专用浏览器（如 Firefox 独立配置），不改动系统全局信任库。

## 第 4 步：查看报文、重放与导入 HAR

- **筛选与查看**：在工作台 **流量** 页可按 URL、是否在范围内、来源（人工 / 工具 / AI）筛选，右侧查看完整 Raw Request 与 Raw Response，并可直接把一条流量关联为观察结果或发现的证据。
- **重放请求**：选中流量点击重放（命令行 `tandemsec replay -p demo <流量编号>`）。重放会按 `active_scan` 规则重新做授权判定，范围外目标会被拒绝。
- **导入已有 HAR**：如果你用浏览器开发者工具或其他代理导出了 `.har` 文件，可以直接导入当前项目：

```sh
tandemsec import -p demo har traffic.har
```

## 进阶：Android 模拟器一键配证书与代理

如果你在有 root 权限的 Android 模拟器（支持 Android 7 至 13）里抓 App 流量，可以用内置命令一键把根证书临时挂进系统证书目录并设好全局代理：

```sh
tandemsec android setup --adb "<模拟器目录>/nx_main/adb.exe" --device 127.0.0.1:16416
```

测试完成后务必执行还原命令：

```sh
tandemsec android restore --adb "<模拟器目录>/nx_main/adb.exe" --device 127.0.0.1:16416
```

::: warning 注意事项
- 默认代理地址为 `10.0.2.2:8899`（模拟器访问宿主机的常用地址），可用 `--host` 和 `--port` 修改；`adb` 已在 PATH 中时可省略 `--adb`。
- 根证书采用临时挂载，模拟器重启后会自动失效，但**全局代理设置不会随重启清除**，用完一定要运行 `restore`，否则模拟器后续可能无法联网。
- 执行 `setup` 后需重启目标 App 才会读取新证书。
:::
