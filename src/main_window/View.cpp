#include "MainWindow.h"

#include <AUI/ASS/ASS.h>
#include <AUI/Util/UIBuildingHelpers.h>
#include <AUI/View/ACheckBox.h>
#include <AUI/View/ADrawableView.h>
#include <AUI/View/AScrollArea.h>
#include <AUI/View/ATabView.h>

#include "Match.h"
#include "I18n.h"
#include "Region.h"
#include "main_window/Common.h"
#include "Report.h"
#include "Shell.h"
#include "StreamerMode.h"

using namespace ass;
using namespace declarative;
using namespace net;
using namespace main_window;

namespace {

/// English; shown in the current language.
constexpr auto HINTS = std::to_array<AStringView>({
    "A route into the tunnel with the VPN off: raise the metric of the adapter.",
    "A broken Winsock: netsh winsock reset and a reboot.",
    "Leftover TUN/TAP adapters: remove them in Device Manager (show the hidden devices).",
    "A leftover proxy: Settings → Network → Proxy.",
    "DNS: ipconfig /flushdns, check NRPT and DoH.",
    "MTU when the connection drops: 1400–1420 on the tunnel adapter.",
});

constexpr AStringView ADMIN_TEXT = "administrator rights";
constexpr AStringView NO_ADMIN_TEXT = "without administrator rights (some of the data is unavailable)";

/// Label of a row of the IP addresses card. The domestic zone is called after the region.
AString ipRowLabel(Zone zone) {
    switch (zone) {
        case Zone::FOREIGN:
            return "Abroad"_i18n;
        case Zone::BLOCKED:
            return "Blocked"_i18n;
        case Zone::DOMESTIC:
            break;
    }
    switch (region::current()) {
        case region::Region::RUSSIA:
            return "In Russia"_i18n;
        case region::Region::CHINA:
            return "In China"_i18n;
        case region::Region::INTERNATIONAL:
            return "Global"_i18n;
    }
    return {};
}

AString ipText(const AOptional<ZoneIp>& z) {
    if (!z) {
        return "…";
    }
    if (!z->ip) {
        return "—";
    }
    if (z->geo && !z->geo->country.empty()) {
        return "{} · {}"_format(*z->ip, z->geo->country);
    }
    return *z->ip;
}

_<AView> sectionHeader(AStringView icon, const AString& title) {
    return Horizontal { emoji(icon, 16_dp), text(title, { ".w700" }, 15_dp) } AUI_LET {
        it->addAssName(".section_header");
        it->setCustomStyle({ LayoutSpacing { 6_dp } });
    };
}

_<AView> iconButton(_<AView> icon, std::function<void()> onClick) {
    return Button { .content = std::move(icon), .onClick = std::move(onClick) } AUI_OVERRIDE_STYLE {
        Padding { 8_dp, 12_dp },
    };
}

_<AView> findingRow(AColor color, AStringView icon, const AString& message) {
    return Horizontal { emoji(icon, 15_dp), wrapped(message) } AUI_LET {
        it->addAssName(".finding");
        it->setCustomStyle({ BorderLeft { 3_dp, color }, LayoutSpacing { 8_dp } });
    };
}

_<AView> findingsList(const AVector<Finding>& findings) {
    _<AViewContainer> box = Vertical {} AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp } };
    if (findings.empty()) {
        box->addView(findingRow(theme::textColor(Severity::OK), "check", "No obvious problems found."_i18n));
    }
    for (const auto& f : findings) {
        switch (f.level) {
            case Level::ERR:
                box->addView(findingRow(theme::textColor(Severity::BAD), "cross", f.message));
                break;
            case Level::WARN:
                box->addView(findingRow(theme::textColor(Severity::WARN), "warning", f.message));
                break;
            case Level::INFO:
                box->addView(findingRow(theme::INFO_BLUE, "info", f.message));
                break;
        }
    }
    return box;
}

_<AView> hintsList() {
    _<AViewContainer> box = Vertical {
        Horizontal { emoji("bulb", 14_dp), text("Hints"_i18n, { ".muted", ".w700" }) }
            AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp }, Margin { 10_dp, 0, 0 } },
    } AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp } };
    for (auto hint : HINTS) {
        box->addView(wrapped("• " + i18n::text(hint)) AUI_LET {
            it->setCustomStyle({ TextColor { theme::MUTED_GREY }, FontSize { 12_dp }, Expanding { 1, 0 } });
        });
    }
    return box;
}

_<AView> sectionView(const Section& section) {
    _<AViewContainer> page = Vertical {} AUI_OVERRIDE_STYLE { Padding { 6_dp }, LayoutSpacing { 4_dp } };
    if (section.tables.empty() && section.text.empty()) {
        page->addView(Centered {
            text("— no data —"_i18n) AUI_LET {
                it->setCustomStyle({ TextColor { rgb(0x607d8b) }, FontSize { 13_dp }, Padding { 24_dp } });
            },
        });
    }
    for (const auto& table : section.tables) {
        page->addView(text(table.name, { ".muted", ".w700" }) AUI_OVERRIDE_STYLE { Margin { 6_dp, 0, 0 } });
        page->addView(fitTable(table.columns, table.rows));
    }
    if (section.text.empty()) {
        return page;
    }
    _<AViewContainer> textBox = Vertical {};
    for (const auto& line : lines(section.text)) {
        textBox->addView(text(line.empty() ? AString(" ") : line));
    }
    page->addView(AScrollArea::Builder().withContents(textBox).build() AUI_LET {
        it->addAssName(".textbox");
        it->setCustomStyle({ MaxSize { {}, 220_dp }, Expanding { 1, 0 } });
    });
    return page;
}

AString monitorFooter(const AOptional<MonitorResult>& result, bool enabled) {
    if (!enabled) {
        return "monitoring is off"_i18n;
    }
    if (!result) {
        return "monitoring is on"_i18n;
    }
    switch (result->state) {
        case MonitorState::OK:
            return "the tunnel is fine"_i18n;
        case MonitorState::SUSPECT:
            return "there are doubts"_i18n;
        case MonitorState::BAD:
            return "the tunnel is unstable"_i18n;
        case MonitorState::OFF:
            break;
    }
    return "VPN off"_i18n;
}

}   // namespace

_<AView> MainWindow::streamerBanner() {
    return Horizontal {
        Centered { emoji("antenna", 16_dp) },
        wrapped("Streamer mode is on: OBS is running, IP addresses are hidden."_i18n, { ".w600" }),
        iconButton(emoji("cross", 12_dp), [this] { mStreamerBannerClosed = true; }),
    } AUI_LET {
        it->addAssName(".finding");
        it->setCustomStyle({ BorderLeft { 3_dp, theme::textColor(Severity::WARN) }, LayoutSpacing { 8_dp } });
        connect(AUI_REACT(*streamer::mode() && !*mStreamerBannerClosed ? Visibility::VISIBLE : Visibility::GONE),
                AUI_SLOT(it)::setVisibility);
    };
}

_<AView> MainWindow::header() {
    const bool admin = isAdmin();
    return Horizontal {
        Button {
            .content =
                Horizontal {
                    Icon { AUI_REACT(emojiUrl(*mChecking ? "hourglass" : "play")) }
                        AUI_OVERRIDE_STYLE { FixedSize { 14_dp, 14_dp } },
                    Label { AUI_REACT(AString(*mChecking ? "Checking…"_i18n : "Check everything"_i18n)) },
                } AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp } },
            .onClick = [this] { mTasks << refreshAll(); },
        } AUI_LET {
            it->addAssName(".primary");
            connect(AUI_REACT(!*mChecking), AUI_SLOT(it)::setEnabled);
        },
        CheckBox {
            .checked = AUI_REACT(*mMonitorEnabled),
            .onCheckedChange = [this](bool checked) { mMonitorEnabled = checked; },
            .content = Label { "Tunnel monitoring (60 s)"_i18n },
        },
        iconButton(emoji("palette", 16_dp), [this] { showAccentMenu(); }),
        iconButton(Icon { AUI_REACT(emojiUrl(*mModeIcon)) } AUI_OVERRIDE_STYLE { FixedSize { 16_dp, 16_dp } },
                   [this] { mDark = !*mDark; }),
        iconButton(emoji("globe", 16_dp), [this] { showLanguageMenu(); }),
        Button {
            .content = Horizontal { emoji("clipboard", 16_dp), Label { "Lists"_i18n } }
                AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp } },
            .onClick = [this] { mTasks << editSiteLists(); },
        },
        SpacerExpanding {},
        Horizontal {
            Centered { emoji(admin ? "bolt" : "warning", 14_dp) },
            text(i18n::text(admin ? ADMIN_TEXT : NO_ADMIN_TEXT))
                AUI_OVERRIDE_STYLE { TextColor { admin ? rgb(0x66bb6a) : rgb(0xef5350) } },
        } AUI_OVERRIDE_STYLE { LayoutSpacing { 4_dp } },
        Button { .content = Label { "Save report…"_i18n }, .onClick = [this] { mTasks << exportReport(); } },
    } AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp } };
}

_<AView> MainWindow::footer() {
    return Horizontal {
        Dot { .color = AUI_REACT(*mMonitorEnabled ? monitorColor(*mMonitor) : theme::MONITOR_OFF), .size = 8_dp },
        Caption {
          .text = AUI_REACT(monitorFooter(*mMonitor, *mMonitorEnabled)),
          .color = AUI_REACT(*mMonitorEnabled && *mMonitor ? monitorColor(*mMonitor) : rgb(0x607d8b)),
        },
        SpacerExpanding {},
        text("NetAnal · v1.0") AUI_OVERRIDE_STYLE { FontSize { 12_dp }, TextColor { rgb(0x455a64) } },
    } AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp } };
}

_<AView> MainWindow::statusCard(AStringView icon, const AString& title, std::initializer_list<Sid> ids) {
    AVector<DetailRow> rows;
    for (auto id : ids) {
        rows << DetailRow {
            .label = row(id),
            .value = AUI_REACT(status(id)),
            .country = id == Sid::RESOLVER ? In<AString>(AUI_REACT(*mResolverCountry)) : In<AString>(AString()),
        };
    }
    return DetailCard { .icon = icon, .title = title, .rows = std::move(rows) }();
}

_<AView> MainWindow::dashboard() {
    _<AViewContainer> zones = Horizontal {} AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp } };
    for (auto zone : ZONES) {
        zones->addView(ZoneCard { .zone = zone, .model = mZones[zone], .accent = AUI_REACT(*mAccent) });
    }

    AVector<DetailRow> ipRows;
    for (auto zone : ZONES) {
        const auto& model = mZones[zone];
        ipRows << DetailRow {
            .label = ipRowLabel(zone),
            .value = AUI_REACT(Verdict { ipText(*model->ip) }),
            .country = AUI_REACT(*model->ip ? geoCountry((*model->ip)->geo) : AString()),
        };
    }
    AVector<DetailRow> udpRows;
    for (auto zone : UDP_ZONES) {
        udpRows << DetailRow { .label = AString(zoneName(zone)), .value = AUI_REACT(mUdp[zone]->valueOr(PENDING)) };
    }

    return Vertical {
        Horizontal {
            SummaryCard {
                .state = AUI_REACT(summaryState()),
                .items = AUI_REACT(summaryItems()),
                .progress = AUI_REACT(*mCheck),
            },
            MonitorCard {
                .result = AUI_REACT(*mMonitor),
                .lastCheck = AUI_REACT(*mMonitorLast),
                .secondsLeft = AUI_REACT(*mSecondsLeft),
                .enabled = AUI_REACT(*mMonitorEnabled),
                .onToggle = [this] { mMonitorEnabled = !*mMonitorEnabled; },
            },
        } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp } },
        sectionHeader("pin", "Availability by zone"_i18n),
        zones,
        Horizontal {
            statusCard("lock", "VPN and routing"_i18n,
                       { Sid::VPN, Sid::ROUTE, Sid::SPLIT, Sid::VPN_QUALITY, Sid::DIAGNOSIS }),
            statusCard("compass", "DNS", { Sid::DNS_LIVE, Sid::RESOLVER, Sid::SPLIT_DNS, Sid::CENSORSHIP, Sid::CACHE }),
        } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp } },
        Horizontal {
            DetailCard { .icon = "globe", .title = "IP addresses"_i18n, .rows = std::move(ipRows) },
            statusCard("gear", "System"_i18n, { Sid::PROXY, Sid::ADAPTERS }),
            DetailCard { .icon = "gamepad", .title = "UDP (games)"_i18n, .rows = std::move(udpRows) },
        } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp } },
        wrapped(i18n::text("Available means at least 80 % of the sites of the zone answered. The speed is a "
                           "multi-thread download, the ping is the lowest TCP RTT."))
            AUI_OVERRIDE_STYLE { TextColor { rgb(0x757575) }, Expanding { 1, 0 } },
    } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp }, Padding { 0, 4_dp, 0, 0 } };
}

_<AView> MainWindow::summaryTab() {
    return AScrollArea::Builder()
        .withContents(Vertical {
            Dynamic<AVector<Finding>> { .value = AUI_REACT(*mFindings), .view = findingsList },
            hintsList(),
        } AUI_OVERRIDE_STYLE { LayoutSpacing { 6_dp }, Padding { 4_dp } })
        .withExpanding()
        .build();
}

_<AView> MainWindow::systemTab() {
    struct Nav {
        AVector<AString> titles;
        size_t selected;
    };
    auto nav = Dynamic<Nav> {
        .value =
            AUI_REACT([&] {
                Nav n { .titles = { "Online (details)"_i18n }, .selected = *mSystemIndex };
                for (const auto& s : mSnapshot->sections) {
                    n.titles << s.title;
                }
                return n;
            }()),
        .view =
            [this](const Nav& n) {
                _<AViewContainer> list = Vertical {};
                for (size_t i = 0; i < n.titles.size(); ++i) {
                    list->addView(text(n.titles[i], { ".navitem" }) AUI_LET {
                        it->setCustomStyle({ Expanding { 1, 0 } });
                        it->setAssName(".navitem_selected", i == n.selected);
                        connect(it->clicked, [this, i] { mSystemIndex = i; });
                    });
                }
                return list;
            },
    }() AUI_LET {
        it->addAssName(".navlist");
        it->setCustomStyle({ FixedSize { 190_dp, {} } });
    };

    auto onlineTable = StretchTable {
        .columns = { "Zone"_i18n, "Check"_i18n, "Target"_i18n, "DNS", "TCP 443", "HTTP (proxy)"_i18n,
                      "HTTP (direct)"_i18n },
        .rows = AUI_REACT(*mOnlineRows),
    }();
    auto page = AScrollArea::Builder().withExpanding().build() AUI_OVERRIDE_STYLE {
        ScrollbarAppearance { ScrollbarAppearance::ON_DEMAND, ScrollbarAppearance::NEVER },
    };
    connect(AUI_REACT(*mSystemIndex), [this, page = page.get(), onlineTable](size_t index) {
        if (index == 0 || index > mSnapshot->sections.size()) {
            page->setContents(Vertical { onlineTable } AUI_OVERRIDE_STYLE { Padding { 4_dp } });
            return;
        }
        page->setContents(sectionView(mSnapshot->sections[index - 1]));
    });
    connect(mSnapshot.changed, [this] { mSystemIndex.notify(); });

    return Horizontal {
        AScrollArea::Builder().withContents(nav).build()
            AUI_OVERRIDE_STYLE { FixedSize { 190_dp, {} }, Expanding { 0, 1 } },
        page,
    } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp }, Padding { 4_dp, 0, 0 } };
}
