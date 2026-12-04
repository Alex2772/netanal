#include <iostream>
#include <ranges>

#include <AUI/Platform/Entry.h>

#include "Console.h"
#include "I18n.h"
#include "Match.h"
#include "Online.h"
#include "Region.h"
#include "Report.h"
#include "Settings.h"
#include "Shell.h"
#include "System.h"

using namespace net;

namespace {

/// The help, a line per string.
AString usage() {
    AVector<AString> lines;
    lines << "NetAnal — network, tunnel and DNS diagnostics (console mode)."_i18n;
    lines << "";
    lines << "Usage: netanal_cli [--cli] [--export FILE] [--online] [--lang CODE] [--region ID]"_i18n;
    lines << "";
    lines << "  --cli           report on the network configuration (the default)"_i18n;
    lines << "  --export FILE   save the report as JSON (netanal-report.json by default)"_i18n;
    lines << "  --online        after the report, check the sites of every zone from sites.json"_i18n;
    lines << "  --lang CODE     the language of the texts: en-US, ru-RU or zh-CN (settings.json, then the system)"_i18n;
    lines << i18n::text(
        "  --region ID     whose sites to check: ru, cn or intl (settings.json, then the region of the language)");
    lines << "  --help          this help"_i18n;
    return join(lines, "\n");
}

AString httpCell(const HttpResult& r) {
    return match(
        r, [](const HttpAnswered& a) { return i18n::text("{} · {:.0f} ms").format(a.status, a.rtt.count()); },
        [](const HttpFailed& f) { return f.sslError ? AString("SSL cert (missing CA?)"_i18n) : "✗ " + f.error; });
}

void printEvent(const OnlineEvent& event) {
    match(
        event,
        [](const online::SiteChecked& e) {
            const auto& r = e.result;
            const auto dns = match(
                r.dns, [](const Resolved& d) { return join(d.ips, ", "); },
                [](const Failure& f) { return "✗ " + f.error; });
            const auto tcp = match(
                r.tcp, [](Ms ms) { return i18n::text("ok {:.0f} ms").format(ms.count()); },
                [](const Failure& f) { return "✗ " + f.error; });
            std::cout << "[{}] {} | {} | {} | {} | {} | {} -> {}\n"_format(zoneName(r.zone), r.name, r.host, dns, tcp,
                                                                         httpCell(r.http), httpCell(r.httpDirect),
                                                                         siteReachable(r) ? "reachable"_i18n : "no");
        },
        [](const online::DnsServerChecked& e) {
            const auto cell = match(
                e.result,
                [](const DnsAnswer& a) {
                    return i18n::text("ok {:.1f} ms {}").format(a.rtt.count(), join(a.ips, ", "));
                },
                [](const Failure& f) { return "✗ " + f.error; });
            std::cout << "[DNS] {} | {} | {}\n"_format(e.label, e.server, cell);
        },
        [](const online::GatewayChecked& e) {
            const auto cell = match(
                e.result,
                [](const AOptional<int>& ms) { return ms ? i18n::text("ok {} ms").format(*ms) : AString("ok"); },
                [](const Failure& f) { return "✗ " + f.error; });
            std::cout << "[{}] {} | {}\n"_format("Gateway"_i18n, e.gateway, cell);
        },
        [](const online::SpeedMeasured& e) {
            const auto cell = match(
                e.result,
                [](const Speed& s) {
                    return i18n::text("{:.1f} Mbit/s ({} bytes in {} s)").format(s.mbps, s.bytes, s.seconds);
                },
                [](const Failure& f) { return "✗ " + f.error; });
            std::cout << "[{}] {} | {}\n"_format("Speed"_i18n, zoneName(e.zone), cell);
        },
        [](const online::IpsDetected& e) {
            for (auto zone : ZONES) {
                const auto& z = e.zones[zone];
                const auto geo = z.geo ? "{} {} {}"_format(z.geo->country, z.geo->asn, z.geo->org) : AString("—");
                const auto route = [](const Egress& eg) { return eg.viaTunnel ? "tunnel"_i18n : "direct"_i18n; };
                const auto egress = z.egress ? "{} ({})"_format(z.egress->ip, route(*z.egress)) : AString("—");
                std::cout << "[IP] {} | {} | {} | {}\n"_format(zoneName(zone), z.ip.valueOr("—"), geo, egress);
            }
        },
        [](const online::UdpChecked& e) {
            const auto cell = match(
                e.result,
                [](const UdpZoneOk& u) {
                    AVector<AString> ports;
                    for (auto p : u.ports) {
                        ports << AString::number(p);
                    }
                    return "{} ms · loss {}% · ports {}"_i18n.format(u.rtt, u.loss, join(ports, ", "));
                },
                [](const UdpZoneFailed& f) { return "✗ " + f.error; });
            std::cout << "[UDP] {} | {}\n"_format(zoneName(e.zone), cell);
        },
        [](const online::Done&) { std::cout << "[{}]\n"_format("done"_i18n); });
    std::cout.flush();
}

/// The value of the option "--name=value" or "--name value" at `index`, which then moves past the value; empty if
/// the argument is another one.
AOptional<AString> optionValue(AStringView name, const AVector<AString>& args, size_t& index) {
    const auto prefix = "--{}="_format(name);
    const auto& arg = args[index];
    if (arg.startsWith(prefix)) {
        return AString(AStringView(arg).substr(prefix.length()));
    }
    if (arg != "--{}"_format(name)) {
        return std::nullopt;
    }
    if (++index >= args.size()) {
        std::cerr << "{} --{}\n"_format("A value is expected after"_i18n, name);
        std::exit(2);
    }
    return args[index];
}

}   // namespace

AUI_ENTRY {
    setupConsole();
    auto settings = loadSettings();
    // the command line wins over settings.json
    AOptional<APath> exportPath;
    bool runOnlineCheck = false;
    bool help = false;
    const AVector<AString> arguments(args.begin(), args.end());
    for (size_t i = 1; i < arguments.size(); ++i) {   // args[0] is the executable
        const auto& arg = arguments[i];
        if (arg == "--help" || arg == "-h") {
            help = true;
        } else if (arg == "--online") {
            runOnlineCheck = true;
        } else if (arg.startsWith("--export")) {
            if (arg == "--export") {
                if (++i >= arguments.size()) {
                    std::cerr << "{} --export\n"_format("A value is expected after"_i18n);
                    return 2;
                }
                exportPath = APath(arguments[i]);
            } else {
                exportPath = APath(AStringView(arg).substr(arg.find('=') + 1));
            }
        } else if (auto value = optionValue("lang", arguments, i)) {
            settings.language = std::move(*value);
        } else if (auto value = optionValue("region", arguments, i)) {
            settings.region = std::move(*value);
        } else if (arg != "--cli") {
            // the texts are still in the language of the settings: the argument is not trusted
            settings.apply();
            std::cerr << "{}: {}\n"_format("Unknown argument"_i18n, arg) << usage() << "\n";
            return 2;
        }
    }

    // the texts follow the settings and the command line from here on
    settings.apply();
    if (help) {
        std::cout << usage() << "\n";
        return 0;
    }

    const auto snapshot = collectSystem();
    const auto findings = analyze(snapshot);
    std::cout << renderText(snapshot, findings) << std::endl;
    if (exportPath) {
        if (!exportReport(*exportPath, snapshot, findings)) {
            std::cerr << "\n{} {}\n"_format("Could not write"_i18n, exportPath->toStdString());
            return 1;
        }
        std::cout << "\n{} {}\n"_format("The report is saved:"_i18n, exportPath->toStdString());
    }
    if (runOnlineCheck) {
        std::atomic_bool stop = false;
        std::cout << "\n## " << "Online check"_i18n << "\n";
        runOnline(loadSiteLists(), printEvent, stop);
    }
    return 0;
}
