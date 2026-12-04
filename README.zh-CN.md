# NetAnal

**[English](README.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)**

NetAnal 用于诊断网络配置和 VPN 隧道：哪些网站真正可以访问（本国网站、国外网站和被封锁网站），路由和 DNS 走向哪里，以及 VPN 工具留下了哪些残留（TUN/TAP 适配器、系统代理、Winsock LSP、hosts）。

这是 @MrLargha 的 [netutil](original/) 的 C++ 移植版，基于 [AUI](https://github.com/aui-framework/aui)。可在 Windows 和 Linux 上运行。

## 语言和地区

界面支持英语、俄语和简体中文（`lang/` 中的 `AI18n` 语言目录）。默认跟随系统语言；也可以在窗口中点击地球按钮选择其他语言（NetAnal 会提示重启），或在控制台工具中使用 `--lang`。所选设置保存在可执行文件旁边的 `settings.json` 中。

网站列表取决于地区。地区默认跟随语言，可以在同一个菜单中更改：

| 地区 | 本国网站 | 国外网站 | 被封锁网站 |
|---|---|---|---|
| 俄罗斯（俄语） | Yandex、VK、Gosuslugi…… | Microsoft、Apple、GitHub…… | Instagram、X、YouTube…… |
| 中国（中文） | 百度、腾讯、淘宝、微信…… | Microsoft、Apple、GitHub…… | Google、YouTube、Facebook…… |
| 国际（其他语言） | Google、YouTube、Wikipedia…… | BBC、Reuters…… | 在部分国家被封锁的网站：BT 站点、即时通讯…… |

其余检测目标也会随地区变化：DNS 服务器、STUN 和 NTP 服务器、测速文件、显示 IP 的服务。中文版 Windows 与俄文版、英文版受到同等支持：`ipconfig`、`route print`、`netsh`、`ping` 和 `ipconfig /displaydns` 的输出在三种语言下都能解析。中文文本使用带有汉字的系统字体显示（Windows 上是微软雅黑；在 Linux 上请安装相应字体，例如 `noto-sans-cjk`）。

## 组成

- `core/` — `netanal_core` 库：系统数据的采集与解析（`System`、`Parsers`），DNS 和分流 DNS（`Dns`），网站、UDP 和速度检测（`Probes`、`Http`、`Socket`），在线检查和监控（`Online`），判定（`Verdicts`），文本和 JSON 报告（`Report`），网站列表（`Sites`），语言和地区（`I18n`、`Region`、`Settings`）。平台相关代码位于 `core/src/platform/{win32,linux}`。
- `lang/` — 界面语言目录：`ru-RU.lang`、`zh-CN.lang`。`en-US.lang` 在配置阶段由它们的键生成，不需要手动编辑。
- `src/` — `netanal` 图形界面：主窗口（摘要、隧道监控、分区、VPN、IP、DNS、系统、UDP），摘要页，系统页，网站列表编辑器，托盘和通知。在 Linux 上，托盘使用 StatusNotifierItem（KDE、XFCE、安装了 AppIndicator 扩展的 GNOME）；如果没有托盘，关闭按钮会直接退出程序。
- `cli/` — `netanal_cli` 控制台工具（对应 `netutil.py --cli` / `--export`；`--lang CODE` 和 `--region ID` 用于设置语言和地区）。
- `tests/` — 解析器、判定和语言目录的测试。

```
netanal_cli [--cli] [--export[=file]] [--online] [--lang=code] [--region=id]
```

请以管理员身份运行（Linux 上为 root）：没有相应权限时，部分数据（DNS 缓存、进程、防火墙）无法获取。

## 网站列表

默认每个分区 25 个域名。点击“列表”按钮打开编辑器；列表保存在可执行文件旁边的 `sites.json` 中（俄罗斯以外的地区为 `sites.<region>.json`），程序启动时读取。

## 构建

```bash
cmake -B build -GNinja
cmake --build build --parallel 8
cmake --build build --target Tests && ./build/bin/Tests
```

AUI.Boot 会自动获取 AUI 及其依赖（curl、mbedTLS）。在 Windows 上使用 MSVC 或 MinGW 构建。

## 添加字符串

界面中的文本是源代码中的英文字符串，标记为 `"_i18n`（需要格式化或来自数据表时，则传给 `i18n::text`）。在 `lang/ru-RU.lang` 和 `lang/zh-CN.lang` 中各加一行：以该字符串为键，以译文为值；译文必须保留键中的 `{}` 占位符。在某种语言中写法相同的品牌名无需添加。如果某个字符串在两个语言目录中都没有译文，或者目录中的某一行在源代码中找不到对应内容，测试 `I18n.SourcesAndCatalogs` 就会失败。语言目录中不能有空行。

## 资源

- 图标 — [Noto Emoji](https://github.com/googlefonts/noto-emoji)（Apache License 2.0），`assets/emoji/`。
- 字体 — [Open Sans](https://github.com/googlefonts/opensans)（Apache License 2.0），`assets/font/`。
