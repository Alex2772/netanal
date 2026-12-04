# NetAnal

**[English](README.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)**

NetAnal — диагностика сетевой конфигурации и VPN-туннеля: что реально доступно (RU / зарубежные / заблокированные сайты),
куда идут маршруты и DNS, что осталось от VPN-обходчиков (TUN/TAP-адаптеры, системный прокси, Winsock LSP, hosts).

Порт [netutil](original/) (@MrLargha) на C++ и [AUI](https://github.com/aui-framework/aui). Работает на Windows и Linux.

## Языки и регионы

Интерфейс — на английском, русском и упрощённом китайском (каталоги `AI18n` в `lang/`). По умолчанию язык как в системе;
другой выбирается кнопкой с глобусом в окне (программа предложит перезапуск) или параметром `--lang` консольной версии,
выбор хранится в `settings.json` рядом с исполняемым файлом.

Списки сайтов зависят от региона. Регион следует за языком, его можно сменить там же:

| Регион | Сайты страны | Зарубежные | Заблокированные |
|---|---|---|---|
| Россия (русский) | Яндекс, VK, Госуслуги… | Microsoft, Apple, GitHub… | Instagram, X, YouTube… |
| Китай (китайский) | Baidu, Tencent, Taobao, WeChat… | Microsoft, Apple, GitHub… | Google, YouTube, Facebook… |
| Международный (остальные языки) | Google, YouTube, Wikipedia… | BBC, Reuters… | заблокированные в ряде стран: торренты, мессенджеры… |

Вместе с регионом меняются и остальные цели проверок: DNS-серверы, STUN- и NTP-серверы, файлы теста скорости, сервисы,
показывающие IP. Китайская версия Windows поддерживается наравне с русской и английской: вывод `ipconfig`, `route print`,
`netsh`, `ping` и `ipconfig /displaydns` разбирается на всех трёх языках. Китайский текст рисуется системным шрифтом с
иероглифами (на Windows это Microsoft YaHei; на Linux установите, например, `noto-sans-cjk`).

## Состав

- `core/` — библиотека `netanal_core`: сбор и разбор системных данных (`System`, `Parsers`), DNS и split-DNS
  (`Dns`), пробы сайтов/UDP/скорости (`Probes`, `Http`, `Socket`), онлайн-проверка и мониторинг (`Online`),
  вердикты (`Verdicts`), текстовый и JSON-отчёт (`Report`), списки сайтов (`Sites`); язык и регион — `I18n`, `Region`,
  `Settings`.
  Платформенный код — в `core/src/platform/{win32,linux}`.
- `src/` — GUI `netanal`: главная (сводка, мониторинг туннеля, зоны, VPN, IP, DNS, система, UDP), «Сводка»,
  «Система», редактор списков, трей и уведомления. На Linux трей — StatusNotifierItem (KDE, XFCE, GNOME с
  расширением AppIndicator); если хоста трея нет, крестик закрывает программу.
- `cli/` — консольная `netanal_cli` (аналог `netutil.py --cli` / `--export`; `--lang КОД` и `--region ИД` задают язык и регион).
- `tests/` — тесты парсеров и вердиктов.

```
netanal_cli [--cli] [--export[=файл]] [--online]
```

Запускать от администратора (root на Linux): без прав недоступна часть данных (DNS-кэш, процессы, брандмауэр).

## Списки сайтов

По умолчанию по 25 доменов на зону. Кнопка «Списки» открывает редактор; списки сохраняются в `sites.json` рядом с
исполняемым файлом (для России) или в `sites.<регион>.json` и читаются при старте.

## Сборка

```bash
cmake -B build -GNinja
cmake --build build --parallel 8
cmake --build build --target Tests && ./build/bin/Tests
```

AUI и зависимости (curl, mbedTLS) подтягивает AUI.Boot. Под Windows собирается MSVC или MinGW. Каталог `lang/`
компилируется в каждую программу; `lang/en-US.lang` не редактируется — он генерируется при конфигурации из ключей
остальных каталогов.

## Ресурсы

- Иконки — [Noto Emoji](https://github.com/googlefonts/noto-emoji) (Apache License 2.0), `assets/emoji/`.
- Шрифт — [Open Sans](https://github.com/googlefonts/opensans) (Apache License 2.0), `assets/font/`.
