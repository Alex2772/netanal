# NetAnal

**[English](README.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)**

NetAnal diagnoses the network configuration and the VPN tunnel: what is really reachable (the sites of your country, the
foreign ones and the blocked ones), where the routes and DNS go, and what is left of VPN tools (TUN/TAP adapters, the
system proxy, Winsock LSP, hosts).

A port of [netutil](original/) by @MrLargha to C++ with [AUI](https://github.com/aui-framework/aui). Runs on Windows and
Linux.

## Languages and regions

The interface speaks English, Russian and Simplified Chinese (the `AI18n` catalogs in `lang/`). By default it follows the
locale of the system; another language is chosen with the globe button of the window (NetAnal then offers to restart) or
with `--lang` of the console tool. The choice is stored in `settings.json` next to the executable.

The site lists depend on the region. The region follows the language and is changed in the same menu:

| Region | Sites of the country | Foreign sites | Blocked sites |
|---|---|---|---|
| Russia (Russian) | Yandex, VK, Gosuslugi… | Microsoft, Apple, GitHub… | Instagram, X, YouTube… |
| China (Chinese) | Baidu, Tencent, Taobao, WeChat… | Microsoft, Apple, GitHub… | Google, YouTube, Facebook… |
| International (other languages) | Google, YouTube, Wikipedia… | BBC, Reuters… | blocked in some countries: torrent trackers, messengers… |

The rest of the probes follow the region as well: DNS servers, STUN and NTP servers, the files of the speed test, the
services that show the IP. Chinese Windows is supported on par with Russian and English: the output of `ipconfig`,
`route print`, `netsh`, `ping` and `ipconfig /displaydns` is parsed in all three. Chinese text is drawn with a system
font that has the characters (Microsoft YaHei on Windows; on Linux install one, for example `noto-sans-cjk`).

## Components

- `core/` — the `netanal_core` library: collecting and parsing the system data (`System`, `Parsers`), DNS and split DNS
  (`Dns`), the probes of sites, UDP and speed (`Probes`, `Http`, `Socket`), the online check and monitoring (`Online`),
  verdicts (`Verdicts`), the text and JSON report (`Report`), site lists (`Sites`), the language and the region (`I18n`,
  `Region`, `Settings`). The platform code is in `core/src/platform/{win32,linux}`.
- `lang/` — the catalogs of the interface: `ru-RU.lang`, `zh-CN.lang`. `en-US.lang` is generated at configure time from
  their keys and never edited.
- `src/` — the `netanal` GUI: the main window (summary, tunnel monitoring, zones, VPN, IP, DNS, system, UDP), the
  Summary, the System pages, the editor of the site lists, the tray and notifications. On Linux the tray is a
  StatusNotifierItem (KDE, XFCE, GNOME with the AppIndicator extension); without a tray host the close button quits.
- `cli/` — the `netanal_cli` console tool (the counterpart of `netutil.py --cli` / `--export`; `--lang CODE` and
  `--region ID` set the language and the region).
- `tests/` — the tests of the parsers, the verdicts and the catalogs.

```
netanal_cli [--cli] [--export[=file]] [--online] [--lang=code] [--region=id]
```

Run it as administrator (root on Linux): without the rights some of the data is not available (the DNS cache, the
processes, the firewall).

## Site lists

By default there are 25 domains per zone. The "Lists" button opens the editor; the lists are saved in `sites.json` next
to the executable (`sites.<region>.json` for the regions other than Russia) and are read at start.

## Build

```bash
cmake -B build -GNinja
cmake --build build --parallel 8
cmake --build build --target Tests && ./build/bin/Tests
```

AUI.Boot pulls AUI and its dependencies (curl, mbedTLS). On Windows it builds with MSVC or MinGW.

## Adding a string

A text of the interface is an English string in the sources, marked `"_i18n` (or passed to `i18n::text` when it is
formatted or comes from a data table). Add a line to `lang/ru-RU.lang` and `lang/zh-CN.lang` with the string as the key
and the translation as the value; the translations keep the `{}` placeholders of the key. A brand name that reads the
same in a language needs no line. The test `I18n.SourcesAndCatalogs` fails when a string has no translation in either
catalog or when a catalog line matches nothing in the sources. There are no blank lines in a catalog.

## Resources

- Icons — [Noto Emoji](https://github.com/googlefonts/noto-emoji) (Apache License 2.0), `assets/emoji/`.
- Font — [Open Sans](https://github.com/googlefonts/opensans) (Apache License 2.0), `assets/font/`.
