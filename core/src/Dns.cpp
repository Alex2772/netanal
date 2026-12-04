#include "Dns.h"

#include <algorithm>

#include "I18n.h"
#include "Region.h"

namespace net {

std::span<const AStringView> censoredDomains() {
    using enum region::Region;
    // ELSEWHERE: blocked by the ISPs of several countries
    static constexpr auto IN_RUSSIA = std::to_array<AStringView>({ "instagram.com", "facebook.com" });
    static constexpr auto IN_CHINA = std::to_array<AStringView>({ "google.com", "youtube.com" });
    static constexpr auto ELSEWHERE = std::to_array<AStringView>({ "thepiratebay.org", "nyaa.si" });
    switch (region::current()) {
        case RUSSIA:
            return IN_RUSSIA;
        case CHINA:
            return IN_CHINA;
        case INTERNATIONAL:
            return ELSEWHERE;
    }
    return {};
}

namespace {

bool anySuspicious(std::span<const AString> ips) {
    return std::ranges::any_of(ips, [](const AString& ip) { return isSuspiciousCacheIp(ip); });
}

/// IP of the resolver behind one of `servers`, asked directly over UDP.
AOptional<AString> resolverIp(std::span<const AString> servers) {
    for (const auto& server : servers) {
        auto answer = dnsUdpQuery(server, "whoami.akamai.net");
        if (auto* a = std::get_if<DnsAnswer>(&answer); a && !a->ips.empty()) {
            return a->ips.first();
        }
    }
    return std::nullopt;
}

}   // namespace

Verdict dnsResolutionCheck() {
    enum class Outcome { OK, POISON, FAIL };
    AVector<Outcome> outcomes;
    for (AStringView server : { AStringView("1.1.1.1"), AStringView("8.8.8.8") }) {
        auto answer = dnsUdpQuery(server, "example.com", 3s);
        auto* a = std::get_if<DnsAnswer>(&answer);
        if (!a) {
            outcomes << Outcome::FAIL;
        } else if (!a->ips.empty() && !anySuspicious(a->ips)) {
            outcomes << Outcome::OK;
        } else {
            outcomes << Outcome::POISON;
        }
    }
    if (outcomes.contains(Outcome::OK)) {
        return { .value = "Correct"_i18n, .severity = Severity::OK };
    }
    if (outcomes.contains(Outcome::POISON)) {
        return { .value = "Spoofed"_i18n, .severity = Severity::BAD };
    }
    return { .value = "Blocked (UDP/53)"_i18n, .severity = Severity::BAD };
}

AOptional<Whoami> dnsWhoami() {
    for (AStringView name : { AStringView("whoami.akamai.net"), AStringView("whoami.cloudflare.com") }) {
        auto r = resolveHost(name);
        if (auto* resolved = std::get_if<Resolved>(&r); resolved && !resolved->ips.empty()) {
            return Whoami { .host = AString(name), .ips = resolved->ips };
        }
    }
    return std::nullopt;
}

Verdict dnsCensorshipVerdict(std::span<const CensorshipCheck> checks) {
    for (const auto& c : checks) {
        // the system does not resolve, DoH does: the domain is blocked at DNS
        if (!c.systemOk && c.dohOk && !c.dohIps.empty()) {
            return { .value = i18n::text("Blocks ({})").format(c.domain), .severity = Severity::BAD };
        }
        // the system returned 0.0.0.0 / private / loopback: spoofing
        if (c.systemOk && anySuspicious(c.systemIps)) {
            return { .value = i18n::text("Spoofed ({})").format(c.domain), .severity = Severity::BAD };
        }
    }
    return { .value = "Not filtered"_i18n, .severity = Severity::OK };
}

DnsReport dnsAnalysis() {
    DnsReport report;
    report.direct = dnsResolutionCheck();
    report.whoami = dnsWhoami();
    if (report.whoami && !report.whoami->ips.empty()) {
        report.resolverGeo = getIpGeo(report.whoami->ips.first());
    }
    for (auto domain : censoredDomains()) {
        CensorshipCheck check { .domain = AString(domain) };
        if (auto system = resolveHost(domain); auto* r = std::get_if<Resolved>(&system)) {
            check.systemOk = true;
            check.systemIps = r->ips;
        }
        if (auto doh = dohQuery(domain); auto* ips = std::get_if<AVector<AString>>(&doh)) {
            check.dohOk = true;
            check.dohIps = *ips;
        }
        report.checks << std::move(check);
    }
    report.censorship = dnsCensorshipVerdict(report.checks);
    return report;
}

Verdict resolverVerdict(const DnsReport& report) {
    if (report.resolverGeo && !report.resolverGeo->country.empty()) {
        const auto provider = report.resolverGeo->org.split(' ').first();
        return { .value = "{} · {}"_format(report.resolverGeo->country, provider), .severity = Severity::OK };
    }
    if (report.whoami) {
        return { .value = "resolved (no geo)"_i18n, .severity = Severity::NEUTRAL };
    }
    return { .value = "undefined"_i18n, .severity = Severity::NEUTRAL };
}

Verdict splitDnsCheck(const NetworkState& network) {
    const auto [direct, tunnel] = pathDnsServers(network.adapters);
    if (tunnel.empty()) {
        return { .value = "not set up (one DNS)"_i18n, .severity = Severity::NEUTRAL };
    }
    if (ASet<AString>(tunnel.begin(), tunnel.end()) == ASet<AString>(direct.begin(), direct.end())) {
        return { .value = "not set up (shared DNS)"_i18n, .severity = Severity::NEUTRAL };
    }
    const auto directIp = resolverIp(direct);
    const auto tunnelIp = resolverIp(tunnel);
    if (directIp && tunnelIp && *directIp != *tunnelIp) {
        const auto directGeo = getIpGeo(*directIp);
        const auto tunnelGeo = getIpGeo(*tunnelIp);
        const auto dc = directGeo ? directGeo->country : AString {};
        const auto tc = tunnelGeo ? tunnelGeo->country : AString {};
        if (!dc.empty() && !tc.empty()) {
            const bool ok = region::splitDnsHealthy(dc, tc);
            return {
                .value = i18n::text("active: direct \u2192 {}, VPN \u2192 {}").format(dc, tc),
                .severity = ok ? Severity::OK : Severity::WARN,
            };
        }
        return { .value = i18n::text("active (direct {}, VPN {})").format(*directIp, *tunnelIp),
                 .severity = Severity::OK };
    }
    if (directIp && tunnelIp) {
        return { .value = "both paths through one resolver"_i18n, .severity = Severity::WARN };
    }
    if (directIp) {
        return { .value = "VPN DNS does not answer"_i18n, .severity = Severity::BAD };
    }
    if (tunnelIp) {
        return { .value = "direct DNS does not answer"_i18n, .severity = Severity::BAD };
    }
    return { .value = "DNS does not answer"_i18n, .severity = Severity::BAD };
}

}   // namespace net
