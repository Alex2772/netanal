#include "MainWindow.h"

#include "I18n.h"
#include "Settings.h"

#include <AUI/ASS/ASS.h>
#include <AUI/Action/AMenu.h>
#include <AUI/Platform/ADesktop.h>
#include <AUI/Platform/AMessageBox.h>
#include <AUI/Platform/AProcess.h>
#include <AUI/Thread/AFutureCpp20Coro.h>
#include <AUI/Thread/AThreadPool.h>
#include <AUI/Util/UIBuildingHelpers.h>
#include <AUI/View/AScrollArea.h>

#include "Match.h"
#include "main_window/Common.h"
#include "Platform.h"
#include "Shell.h"
#include "Report.h"
#include "SiteListDialog.h"
#include "Streamer.h"
#include "StreamerMode.h"

using namespace ass;
using namespace declarative;
using namespace net;
using namespace main_window;

namespace {

constexpr auto MONITOR_PERIOD = std::chrono::seconds(60);
constexpr auto SPEED_PAUSE = std::chrono::seconds(300);
constexpr auto STREAMER_PERIOD = std::chrono::seconds(5);

struct TunnelProbe {
    MonitorResult result;
    bool speedMeasured = false;
};

/// The monitor check; the speed test runs only when in doubt, and at most once per SPEED_PAUSE.
TunnelProbe probeTunnel(bool speedAllowed) {
    auto r = monitorProbe();
    if (r.state != MonitorState::SUSPECT) {
        return { .result = std::move(r) };
    }
    if (!speedAllowed) {
        r.checks << MonitorCheck {
            .label = "Speed"_i18n, .value = "not measured (pause)"_i18n, .severity = Severity::NEUTRAL
        };
        return { .result = std::move(r) };
    }
    const auto urls = speedEndpoints(Zone::FOREIGN);
    const auto sp = speedTest(urls);
    if (auto s = std::get_if<Speed>(&sp); s && s->mbps >= 5.0) {
        r.checks << MonitorCheck {
            .label = "Speed"_i18n, .value = i18n::text("{:.0f} Mbit/s").format(s->mbps), .severity = Severity::OK
        };
        r.state = MonitorState::OK;
        r.detail = i18n::text("{}, speed {:.1f} Mbit/s").format(r.detail, s->mbps);
    } else {
        r.checks << MonitorCheck { .label = "Speed"_i18n, .value = "low"_i18n, .severity = Severity::BAD };
        r.state = MonitorState::BAD;
        r.detail = i18n::text("the tunnel is unstable ({})").format(r.detail);
    }
    return { .result = std::move(r), .speedMeasured = true };
}

}   // namespace

MainWindow::MainWindow()
  : AWindow(i18n::text("NetAnal — network diagnostics {}").format(platform::osTitle()), 1180_dp, 800_dp),
    mSites(loadSiteLists()),
    mAccent(theme::ACCENTS[0].color) {
    theme::apply(*mAccent, *mDark);
    for (auto zone : ZONES) {
        mZones[zone] = _new<ZoneModel>();
        mZones[zone]->stats = ZoneStats { .total = mSites[zone].size() };
    }

    setContents(Vertical {
        streamerBanner(),
        Horizontal {
            emoji("bolt", 20_dp),
            text("NETANAL", { ".w800" }, 21_dp),
            text("tunnel · network · DNS diagnostics"_i18n, { ".muted" }, 12_dp),
        } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp } },
        ActivityBar { AUI_REACT(*mChecking) },
        header(),
        Label { AUI_REACT(streamer::hide(*mStatusText)) } AUI_OVERRIDE_STYLE { TextColor { rgb(0x757575) } },
        TabView {
            .tabs = {
                {
                    .title = "Home"_i18n,
                    .content = AScrollArea::Builder().withContents(dashboard()).withExpanding().build(),
                },
                { .title = "Summary"_i18n, .content = summaryTab() },
                { .title = "System"_i18n, .content = systemTab() },
            },
        } AUI_OVERRIDE_STYLE { Expanding {} },
        footer(),
    } AUI_OVERRIDE_STYLE { LayoutSpacing { 8_dp } });

    mTray = std::make_unique<Tray>(Tray::Actions {
        .onOpen = [this] { showNormal(); },
        .onQuit = [this] { quitApp(); },
    });
    mTray->setToolTip("NetAnal");

    connect(mAccent.changed, me::applyTheme);
    connect(mDark.changed, me::applyTheme);
    connect(mDark.changed, [this](bool dark) { mModeIcon = dark ? "moon" : "sun"; });
    connect(mMonitorEnabled.changed, me::setMonitorEnabled);
    connect(streamer::mode().changed, [this](bool on) {
        if (!on) {
            mStreamerBannerClosed = false;
        }
    });

    mTasks << refreshAll();
    mTasks << countdownLoop();
    mTasks << streamerLoop();
    setMonitorEnabled(true);
}

MainWindow::~MainWindow() { *mStop = true; }

// ---- theme -----------------------------------------------------------------------------------------------------

void MainWindow::applyTheme() {
    theme::apply(*mAccent, *mDark);
    // resets the cached rules of every view in the window
    setExtraStylesheet(_new<AStylesheet>() AUI_LET { it->setRules({}); });
    redraw();
}

void MainWindow::showAccentMenu() {
    AMenuModel model;
    for (const auto& accent : theme::ACCENTS) {
        model << AMenuItem {
            .name = i18n::text(accent.name),
            .onAction = [this, color = accent.color] { mAccent = color; },
        };
    }
    AMenu::show(model);
}

// ---- language and region ----------------------------------------------------------------------------------------

void MainWindow::showLanguageMenu() {
    // the languages are named in their own words, so they are found whatever the current language is
    AMenuModel languages;
    languages << AMenuItem {
        .name = "Follow the system"_i18n,
        .onAction = [this] {
            auto settings = loadSettings();
            settings.language = std::nullopt;
            restartWith(std::move(settings));
        },
    };
    for (auto code : i18n::LANGUAGES) {
        languages << AMenuItem {
            .name = i18n::nativeName(code),
            .onAction = [this, code] { chooseLanguage(code); },
        };
    }
    AMenuModel regions;
    regions << AMenuItem {
        .name = "Follow the language"_i18n,
        .onAction = [this] {
            auto settings = loadSettings();
            settings.region = std::nullopt;
            restartWith(std::move(settings));
        },
    };
    for (auto region : region::REGIONS) {
        regions << AMenuItem {
            .name = region::name(region),
            .onAction = [this, region] { chooseRegion(region); },
        };
    }
    AMenu::show(AMenuModel {
        AMenuItem { .type = AMenu::SUBLIST, .name = "Language"_i18n, .subItems = std::move(languages) },
        AMenuItem { .type = AMenu::SUBLIST, .name = "Region"_i18n, .subItems = std::move(regions) },
    });
}

void MainWindow::chooseLanguage(AStringView code) {
    if (code == i18n::language()) {
        return;
    }
    auto settings = loadSettings();
    settings.language = AString(code);
    restartWith(std::move(settings));
}

void MainWindow::chooseRegion(region::Region region) {
    if (region == region::current()) {
        return;
    }
    auto settings = loadSettings();
    settings.region = AString(region::id(region));
    restartWith(std::move(settings));
}

void MainWindow::restartWith(Settings settings) {
    if (!saveSettings(settings)) {
        mStatusText = "Could not write settings.json"_i18n;
        return;
    }
    const auto question = "The language and the region take effect after a restart. Restart now?"_i18n;
    const auto answer =
        AMessageBox::show(this, "NetAnal", question, AMessageBox::Icon::INFO, AMessageBox::Button::YES_NO);
    if (answer == AMessageBox::ResultButton::YES) {
        relaunch();
        return;
    }
    // the next start uses the settings
    mStatusText = "Saved: the language and the region change after a restart"_i18n;
}

void MainWindow::relaunch() {
    AProcess::create({ .executable = AProcess::self()->getPathToExecutable(), .args = AProcess::ArgStringList {} });
    quitApp();
}

// ---- tray ------------------------------------------------------------------------------------------------------

void MainWindow::onCloseButtonClicked() {
    if (!mTray->hasIcon()) {
        quitApp();
        return;
    }
    // minimise to the tray instead of quitting
    hide();
    mTray->showMessage("NetAnal", "Minimized to the tray: NetAnal keeps watching the tunnel."_i18n, Tray::Kind::INFO);
}

void MainWindow::showNormal() {
    show();
    activate();
}

void MainWindow::quitApp() {
    *mStop = true;
    mMonitorLoop.reset();
    close();
}

// ---- monitor ---------------------------------------------------------------------------------------------------

void MainWindow::setMonitorEnabled(bool enabled) {
    if (enabled) {
        mMonitorLoop = monitorLoop();
        return;
    }
    mMonitorLoop.reset();   // cancels the loop
    mMonitor = std::nullopt;
    mMonitorLast = "—";
    mTray->setColor(theme::MONITOR_OFF);
    mTray->setToolTip("NetAnal — monitoring is off"_i18n);
}

AFuture<> MainWindow::monitorLoop() {
    for (;;) {
        mMonitorNext = Clock::now() + MONITOR_PERIOD;
        const bool speedAllowed = !mLastSpeed || Clock::now() - *mLastSpeed >= SPEED_PAUSE;
        auto probe = co_await (AUI_THREADPOOL { return probeTunnel(speedAllowed); });
        if (probe.speedMeasured) {
            mLastSpeed = Clock::now();
        }
        applyMonitor(std::move(probe.result));
        const auto remaining = std::max(Clock::duration {}, mMonitorNext - Clock::now());
        co_await AThread::asyncSleep(std::chrono::duration_cast<std::chrono::milliseconds>(remaining));
    }
}

AFuture<> MainWindow::countdownLoop() {
    for (;;) {
        if (*mMonitorEnabled) {
            const auto left = std::chrono::duration_cast<std::chrono::seconds>(mMonitorNext - Clock::now()).count();
            mSecondsLeft = int(std::max<long>(0, left));
        } else {
            mSecondsLeft = std::nullopt;
        }
        co_await AThread::asyncSleep(std::chrono::seconds(1));
    }
}

AFuture<> MainWindow::streamerLoop() {
    for (;;) {
        const bool running = co_await (AUI_THREADPOOL { return streamerRunning(); });
        if (running != *streamer::mode()) {
            streamer::mode() = running;
        }
        co_await AThread::asyncSleep(STREAMER_PERIOD);
    }
}

void MainWindow::applyMonitor(MonitorResult result) {
    const auto prev = mMonitor->map([](const MonitorResult& r) { return r.state; });
    const auto color = monitorColor(result);
    mTray->setColor(color);
    mTray->setToolTip(i18n::text("NetAnal — {}: {}").format(monitorStateText(result.state), result.detail));
    if (result.state == MonitorState::BAD && prev != MonitorState::BAD) {
        mTray->showMessage("NetAnal", "⚠️ The tunnel is unstable: "_i18n + result.detail, Tray::Kind::WARNING);
    }
    if (!result.detail.empty()) {
        mMonitorLast = nowText("%H:%M:%S");
    }
    const auto state = result.state;
    mMonitor = std::move(result);
    // the VPN came up: run the full check again
    if (prev == MonitorState::OFF && state != MonitorState::OFF) {
        mStatusText = "VPN is on: running the full check…"_i18n;
        mTasks << refreshAll();
    }
}

// ---- site lists and export -------------------------------------------------------------------------------------

AFuture<> MainWindow::editSiteLists() {
    const auto lists = co_await SiteListDialog::ask(*this, mSites);
    if (!lists) {
        co_return;
    }
    if (std::any_of(lists->begin(), lists->end(), [](const auto& l) { return l.empty(); })) {
        mStatusText = "An empty zone list: the changes are not saved"_i18n;
        co_return;
    }
    if (!saveSiteLists(*lists)) {
        mStatusText = "Could not write sites.json"_i18n;
        co_return;
    }
    mSites = loadSiteLists();
    AVector<AString> counts;
    for (auto zone : ZONES) {
        counts << "{}: {}"_format(zoneName(zone), mSites[zone].size());
    }
    mStatusText = i18n::text("Lists saved ({}) · running the check").format(join(counts, ", "));
    mTasks << checkOnline();
}

AFuture<> MainWindow::exportReport() {
    const auto dir = co_await ADesktop::browseForDir(this);
    if (dir.empty()) {
        co_return;
    }
    const auto path = dir / "netanal-report.json";
    if (net::exportReport(path, *mSnapshot, *mFindings)) {
        setTitle(i18n::text("NetAnal — the report is saved: {}").format(path));
    }
}
