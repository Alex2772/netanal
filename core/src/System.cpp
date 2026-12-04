#include "System.h"

#include <algorithm>

#include "I18n.h"
#include "Match.h"
#include "Shell.h"

namespace net {

namespace {

AString describeDefaults(std::span<const Route> defaults) {
    AString result;
    for (const auto& r : defaults) {
        if (!result.empty()) {
            result += "; ";
        }
        result += i18n::text("{} -> {} (metric {})").format(r.gateway, r.iface, r.metric);
    }
    return result;
}

bool viaTunnel(const Route& r) { return isOnLink(r) || isTunnelIp(r.iface); }

void analyzeRoutes(const SystemSnapshot& s, AVector<Finding>& out) {
    const auto defaults = defaultRoutes(s.network.routes);
    if (defaults.empty()) {
        return;
    }
    const auto& best = defaults.first();
    const auto desc = describeDefaults(defaults);
    const bool bestViaTunnel = viaTunnel(best);
    const bool anyViaTunnel = std::ranges::any_of(defaults, viaTunnel);
    if (defaults.size() > 1 && anyViaTunnel && bestViaTunnel) {
        out << Finding {
            .level = Level::ERR,
            .message = i18n::text("The default route goes into the tunnel: {} -> {} (metric {}), ahead of the "
                                  "physical gateway. ALL traffic goes through the VPN tunnel even with the VPN "
                                  "off. All gateways: {}")
                        .format(best.gateway, best.iface, best.metric, desc)
        };
        return;
    }
    if (defaults.size() > 1) {
        out << Finding {
            .level = Level::WARN,
            .message = i18n::text("Several default routes: {}. Check the metrics: the traffic may go the wrong way.")
                        .format(desc)
        };
        return;
    }
    if (bestViaTunnel) {
        out << Finding {
            .level = Level::WARN,
            .message = i18n::text("The only default route goes through the tunnel ({}). Without the tunnel up "
                                  "there is no Internet.")
                        .format(best.iface)
        };
    }
}

void analyzeAdapters(const SystemSnapshot& s, AVector<Finding>& out) {
    for (const auto& a : s.network.adapters) {
        if (isTunnelAdapter(a)) {
            out << Finding {
                .level = Level::WARN,
                .message = i18n::text("A virtual or tunnel adapter '{}' ({}) is found. Leftover TUN/TAP/WireGuard "
                                      "adapters often break routing.")
                            .format(a.name, a.desc)
            };
        } else if (isVmAdapter(a)) {
            out << Finding {
                .level = Level::INFO,
                .message = i18n::text("The virtual machine adapter '{}' ({}) is usually harmless.")
                            .format(a.name, a.desc)
            };
        }
        if (a.unknown) {
            out << Finding {
                .level = Level::INFO,
                .message = i18n::text("The adapter '{}' is marked as unknown: usually a hidden or leftover driver.")
                            .format(a.name)
            };
        }
        for (const auto& dns : a.dns) {
            const auto d = AString(AString(dns.substr(0, dns.find('('))).trim());
            if (isTunnelIp(d) || d.startsWith("10.") || d.startsWith("127.")) {
                out << Finding {
                    .level = Level::WARN,
                    .message = i18n::text("The DNS of the adapter '{}' points to a tunnel or local resolver {}. "
                                          "With the tunnel off, DNS stops working.")
                                .format(a.name, d)
                };
            }
        }
    }
}

void analyzeProxy(const SystemSnapshot& s, AVector<Finding>& out) {
    if (s.proxy.enabled) {
        const auto& server = s.proxy.server;
        if (server.contains("127.0.0.1") || server.contains("localhost")) {
            out << Finding {
                .level = Level::WARN,
                .message = i18n::text("The system proxy is on and points to a local port: {}. With the proxy "
                                      "client off, the applications lose the Internet.")
                            .format(server)
            };
        } else {
            out << Finding { .level = Level::WARN, .message = i18n::text("The system proxy is on: {}").format(server) };
        }
    }
    if (!s.proxy.pacUrl.empty()) {
        out << Finding { .level = Level::INFO,
                         .message = i18n::text("A PAC script is set: {}").format(s.proxy.pacUrl) };
    }
}

size_t suspiciousRecords(const dns_cache::Records& records) {
    return std::ranges::count_if(records, [](const CacheRecord& r) {
        return std::ranges::any_of(r.ips, [](const AString& ip) { return isSuspiciousCacheIp(ip); });
    });
}

void analyzeDnsCache(const SystemSnapshot& s, AVector<Finding>& out) {
    const auto* records = std::get_if<dns_cache::Records>(&s.dnsCache);
    if (!records || records->empty()) {
        return;
    }
    if (auto sus = suspiciousRecords(*records)) {
        out << Finding {
            .level = Level::WARN,
            .message = i18n::text("{} entries of the DNS cache resolve to suspicious addresses (loopback or "
                                  "private). Flushing the cache makes the names resolve again.")
                        .format(sus)
        };
        return;
    }
    out << Finding {
        .level = Level::INFO, .message = i18n::text("DNS cache: {} entries, none suspicious.").format(records->size())
    };
}

void analyzeWinsock(const SystemSnapshot& s, AVector<Finding>& out) {
    const auto base = baseLsp(s.winsock);
    if (auto third = thirdPartyLsp(s.winsock); !third.empty()) {
        out << Finding {
            .level = Level::WARN,
            .message = i18n::text("Winsock: {} third-party LSP providers (not Microsoft) are found. netsh winsock "
                                  "reset restores the standard catalog (a reboot is needed).")
                        .format(third.size()),
        };
        return;
    }
    if (!base.empty()) {
        out << Finding {
            .level = Level::INFO,
            .message = i18n::text("Winsock: the catalog is standard ({} base providers), no third-party LSP.")
                        .format(base.size()),
        };
    }
}

Verdict cacheVerdict(const DnsCache& cache) {
    return match(
        cache,
        [](dns_cache::NeedsAdmin) {
            return Verdict { .value = "admin rights needed"_i18n, .severity = Severity::NEUTRAL };
        },
        [](dns_cache::Unavailable) { return Verdict { .value = "n/a"_i18n, .severity = Severity::NEUTRAL }; },
        [](const dns_cache::Records& records) {
            if (auto sus = suspiciousRecords(records)) {
                return Verdict { .value = i18n::text("{} suspicious").format(sus), .severity = Severity::WARN };
            }
            return Verdict { .value = "Clean"_i18n, .severity = Severity::OK };
        });
}

}   // namespace

TunnelState tunnelState(const NetworkState& network) {
    TunnelState state;
    for (const auto& a : network.adapters) {
        if (!isTunnelAdapter(a)) {
            continue;
        }
        state.tunnelAdapters << a;
        if (!a.ipv4.empty()) {
            state.activeTunnels << a;
        }
    }
    const auto tunnelIps = tunnelInterfaceIps(network.adapters);
    state.capture = tunnelTrafficFraction(network.routes, tunnelIps);
    state.defaultThroughTunnel = std::ranges::any_of(
        network.routes, [&](const Route& r) { return isDefaultRoute(r) && routeThroughTunnel(r, tunnelIps); });
    return state;
}

AVector<WinsockProvider> baseLsp(std::span<const WinsockProvider> providers) {
    AVector<WinsockProvider> result;
    std::ranges::copy_if(providers, std::back_inserter(result), [](const WinsockProvider& p) {
        const auto type = p.type.lowercase();
        return containsAny(type, { "базовый", "base", "基本" });
    });
    return result;
}

AVector<WinsockProvider> thirdPartyLsp(std::span<const WinsockProvider> providers) {
    AVector<WinsockProvider> result;
    std::ranges::copy_if(baseLsp(providers), std::back_inserter(result), [](const WinsockProvider& p) {
        return !p.path.empty() && !p.path.lowercase().contains("system32");
    });
    return result;
}

AOptional<AString> defaultGateway(const NetworkState& state) {
    const auto tunnelIps = tunnelInterfaceIps(state.adapters);
    AOptional<AString> tunnelGateway;
    for (const auto& r : defaultRoutes(state.routes)) {
        if (isOnLink(r)) {
            continue;
        }
        if (!routeThroughTunnel(r, tunnelIps)) {
            return r.gateway;
        }
        if (!tunnelGateway) {
            tunnelGateway = r.gateway;
        }
    }
    return tunnelGateway;
}

PathDns pathDnsServers(std::span<const Adapter> adapters) {
    PathDns result;
    for (const auto& a : adapters) {
        auto& target = isTunnelAdapter(a) ? result.tunnel : result.direct;
        for (const auto& dns : a.dns) {
            auto d = AString(dns.trim());
            if (d.contains(":") || !isIpish(d) || target.contains(d)) {
                continue;
            }
            target << std::move(d);
        }
    }
    return result;
}

AVector<Finding> analyze(const SystemSnapshot& snapshot) {
    AVector<Finding> findings;
    analyzeRoutes(snapshot, findings);
    analyzeAdapters(snapshot, findings);
    analyzeProxy(snapshot, findings);
    if (snapshot.nrptPolicies > 0) {
        findings << Finding {
            .level = Level::WARN,
            .message = "NRPT name resolution policies are found: VPN clients leave them behind, and they often "
                       "break DNS."_i18n
        };
    }
    if (!snapshot.hostsEntries.empty()) {
        findings << Finding {
            .level = Level::INFO,
            .message = i18n::text("hosts has active entries ({}): check that they are intentional (the hosts page).")
                        .format(snapshot.hostsEntries.size())
        };
    }
    analyzeDnsCache(snapshot, findings);
    analyzeWinsock(snapshot, findings);
    return findings;
}

SystemStatus determineStatus(const SystemSnapshot& snapshot) {
    const auto tunnel = tunnelState(snapshot.network);
    SystemStatus status;

    const bool active = !tunnel.activeTunnels.empty();
    status.vpnActive = active && tunnel.carriesTraffic();
    if (status.vpnActive) {
        status.vpn = { .value = "Active"_i18n, .severity = Severity::OK };
    } else if (active) {
        status.vpn = { .value = "Adapter up, no route"_i18n, .severity = Severity::WARN };
    } else if (!tunnel.tunnelAdapters.empty()) {
        status.vpn = { .value = "Off (adapter left)"_i18n, .severity = Severity::WARN };
    } else {
        status.vpn = { .value = "Off"_i18n, .severity = Severity::NEUTRAL };
    }

    if (tunnel.carriesTraffic()) {
        status.route = { .value = "Through the tunnel"_i18n, .severity = Severity::OK };
    } else if (tunnel.capture.fraction > 0) {
        status.route = { .value = "Partly through the tunnel"_i18n, .severity = Severity::WARN };
    } else {
        status.route = { .value = "Direct"_i18n, .severity = Severity::NEUTRAL };
    }

    status.proxy =
        snapshot.proxy.enabled
            ? Verdict { .value = i18n::text("On ({})").format(snapshot.proxy.server), .severity = Severity::WARN }
            : Verdict { .value = "Off"_i18n, .severity = Severity::NEUTRAL };

    status.cache = cacheVerdict(snapshot.dnsCache);

    if (auto third = thirdPartyLsp(snapshot.winsock); !third.empty()) {
        status.winsock = { .value = i18n::text("{} third-party").format(third.size()), .severity = Severity::WARN };
    } else if (!baseLsp(snapshot.winsock).empty()) {
        status.winsock = { .value = "Standard"_i18n, .severity = Severity::OK };
    } else {
        status.winsock = { .value = "n/a"_i18n, .severity = Severity::NEUTRAL };
    }

    if (tunnel.tunnelAdapters.empty()) {
        status.adapters = { .value = "None"_i18n, .severity = Severity::OK };
    } else if (auto leftover = tunnel.tunnelAdapters.size() - tunnel.activeTunnels.size()) {
        status.adapters = {
            .value = i18n::text("{} ({} active, {} left)")
                        .format(tunnel.tunnelAdapters.size(), tunnel.activeTunnels.size(), leftover),
            .severity = Severity::WARN
        };
    } else {
        status.adapters = {
            .value = i18n::text("{} (active)").format(tunnel.tunnelAdapters.size()), .severity = Severity::NEUTRAL
        };
    }
    return status;
}

}   // namespace net
