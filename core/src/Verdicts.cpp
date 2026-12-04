#include "Verdicts.h"

#include <algorithm>
#include <numeric>

#include "I18n.h"
#include "Match.h"
#include "Sites.h"

namespace net {

namespace {

bool answered(const HttpResult& r) { return std::holds_alternative<HttpAnswered>(r); }

bool sslError(const HttpResult& r) {
    auto* failed = std::get_if<HttpFailed>(&r);
    return failed && failed->sslError;
}

double mean(std::span<const double> values) {
    return std::accumulate(values.begin(), values.end(), 0.0) / double(values.size());
}

AOptional<double> ratio(const ZoneStats& s) {
    if (s.total == 0) {
        return std::nullopt;
    }
    return double(s.ok) / double(s.total);
}

}   // namespace

bool siteReachable(const SiteResult& result) {
    if (answered(result.http) || answered(result.httpDirect)) {
        return true;
    }
    const bool tcpOk = std::holds_alternative<Ms>(result.tcp);
    return result.zone == Zone::DOMESTIC && tcpOk && (sslError(result.http) || sslError(result.httpDirect));
}

Verdict zoneStatus(size_t ok, size_t total) {
    if (total == 0) {
        return { .value = "—", .severity = Severity::NEUTRAL };
    }
    const double r = double(ok) / double(total);
    if (r >= 0.8) {
        return { .value = "REACHABLE"_i18n, .severity = Severity::OK };
    }
    if (r < 0.5) {
        return { .value = "UNREACHABLE"_i18n, .severity = Severity::BAD };
    }
    return { .value = "PARTIAL"_i18n, .severity = Severity::WARN };
}

Verdict vpnQualityVerdict(const ZoneStats& foreign) {
    AString latency;
    if (!foreign.lats.empty()) {
        auto sorted = foreign.lats;
        std::ranges::sort(sorted);
        if (const auto median = int(sorted[sorted.size() / 2])) {
            latency = i18n::text(" · {} ms").format(median);
        }
    }
    return match(
        foreign.speed,
        [](SpeedPending) -> Verdict { return { .value = "checking…"_i18n, .severity = Severity::NEUTRAL }; },
        [](const Failure&) -> Verdict {
            return { .value = "The tunnel passes no traffic"_i18n, .severity = Severity::BAD };
        },
        [&](const Speed& s) -> Verdict {
            const auto base = i18n::text("{:.1f} Mbit/s{}").format(s.mbps, latency);
            if (s.mbps < 1.0) {
                return { .value = i18n::text("Critically slow ({})").format(base), .severity = Severity::BAD };
            }
            if (s.mbps < 5.0) {
                return { .value = i18n::text("Heavily throttled ({})").format(base), .severity = Severity::BAD };
            }
            if (s.mbps < 15) {
                return { .value = i18n::text("Slow ({})").format(base), .severity = Severity::WARN };
            }
            return { .value = i18n::text("OK ({})").format(base), .severity = Severity::OK };
        });
}

Verdict splitTunnelingStatus(const PerZone<ZoneIp>& zones, bool vpnActive) {
    if (!vpnActive) {
        return { .value = "VPN off"_i18n, .severity = Severity::NEUTRAL };
    }
    const auto& domestic = zones[Zone::DOMESTIC];
    const auto& foreign = zones[Zone::FOREIGN];
    if (domestic.ip && foreign.ip && *domestic.ip != *foreign.ip) {
        return { .value = i18n::text("Active ({} -> {}, foreign -> {})")
                     .format(zoneShortName(Zone::DOMESTIC), *domestic.ip, *foreign.ip),
                 .severity = Severity::OK };
    }
    // fallback: the local path, for WireGuard/AmneziaWG where routing is IP-level
    if (domestic.egress && foreign.egress && !domestic.egress->viaTunnel && foreign.egress->viaTunnel) {
        return { .value = i18n::text("Active ({} direct)").format(zoneShortName(Zone::DOMESTIC)),
                 .severity = Severity::OK };
    }
    // only the blocked resources go through the tunnel (geosite/geoip ru-blocked rules)
    const auto& blocked = zones[Zone::BLOCKED];
    if (domestic.ip && blocked.ip && *domestic.ip != *blocked.ip) {
        return { .value = i18n::text("Active (only blocked -> {})").format(*blocked.ip), .severity = Severity::OK };
    }
    if (foreign.ip && domestic.ip == foreign.ip) {
        return { .value = "No (full tunnel)"_i18n, .severity = Severity::NEUTRAL };
    }
    return { .value = "undefined"_i18n, .severity = Severity::NEUTRAL };
}

AOptional<Verdict> vpnDiagnosis(const PerZone<ZoneStats>& zones, bool vpnActive) {
    const auto domestic = ratio(zones[Zone::DOMESTIC]);
    const auto fo = ratio(zones[Zone::FOREIGN]);
    const auto bl = ratio(zones[Zone::BLOCKED]);
    if (!domestic || !fo || !bl) {
        return std::nullopt;   // no data yet
    }
    constexpr double HALF = 0.5;
    if (!vpnActive) {
        if (*bl < HALF) {
            return Verdict {
                .value = "VPN off (the blocked sites are unreachable, as expected)"_i18n, .severity = Severity::NEUTRAL
            };
        }
        return std::nullopt;
    }
    if (*domestic < HALF && *fo < HALF) {
        return Verdict {
            .value = i18n::text("The VPN is dead: the tunnel is up, but neither {} nor the foreign sites open. "
                                "Change the location or the provider")
                        .format(zoneShortName(Zone::DOMESTIC)),
            .severity = Severity::BAD
        };
    }
    if (*domestic < HALF) {
        return Verdict {
            .value = i18n::text("Split tunneling problem: the foreign and the blocked sites work, but {} does not "
                                "go direct")
                        .format(zoneShortName(Zone::DOMESTIC)),
            .severity = Severity::BAD
        };
    }
    if (*fo < HALF) {
        return Verdict {
            .value = "The VPN does not pass the foreign sites. Change the location or the provider"_i18n,
            .severity = Severity::BAD
        };
    }
    if (*bl < HALF) {
        return Verdict {
            .value = i18n::text("The VPN does not get around the blocks: {} and the foreign sites are fine, the "
                                "blocked ones do not open")
                        .format(zoneShortName(Zone::DOMESTIC)),
            .severity = Severity::BAD
        };
    }
    return std::nullopt;
}

AOptional<double> filteredAvg(std::span<const double> values) {
    if (values.empty()) {
        return std::nullopt;
    }
    if (values.size() < 4) {
        return mean(values);
    }
    AVector<double> sorted(values.begin(), values.end());
    std::ranges::sort(sorted);
    const auto n = sorted.size();
    const double q1 = sorted[n / 4];
    const double q3 = sorted[3 * n / 4];
    const double iqr = q3 - q1;
    AVector<double> kept;
    std::ranges::copy_if(values, std::back_inserter(kept),
                         [&](double v) { return q1 - 1.5 * iqr <= v && v <= q3 + 1.5 * iqr; });
    return kept.empty() ? mean(values) : mean(kept);
}

AString zoneCountsText(const PerZone<AVector<bool>>& cells) {
    AString text;
    for (auto zone : ZONES) {
        const auto& c = cells[zone];
        if (!text.empty()) {
            text += "  ·  ";
        }
        text += "{} {}/{}"_format(zoneName(zone), std::ranges::count(c, true), c.size());
    }
    return text;
}

}   // namespace net
