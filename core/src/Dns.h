#pragma once

#include <span>

#include "Probes.h"
#include "Severity.h"
#include "System.h"

namespace net {

/// Domains blocked in the region at the DNS level: used to detect DNS censorship.
std::span<const AStringView> censoredDomains();

/// Resolution straight through 1.1.1.1 / 8.8.8.8, past the system cache.
Verdict dnsResolutionCheck();

/// The resolver that actually answers (whoami.akamai.net / whoami.cloudflare.com).
struct Whoami {
    AString host;
    AVector<AString> ips;
};

AOptional<Whoami> dnsWhoami();

struct CensorshipCheck {
    AString domain;
    bool systemOk = false;
    AVector<AString> systemIps;
    bool dohOk = false;
    AVector<AString> dohIps;
};

/// "Blocks (domain)" / "Spoofed (domain)" / "Not filtered".
Verdict dnsCensorshipVerdict(std::span<const CensorshipCheck> checks);

struct DnsReport {
    Verdict direct;
    AOptional<Whoami> whoami;
    AOptional<Geo> resolverGeo;
    AVector<CensorshipCheck> checks;
    Verdict censorship;
};

/// Full DNS analysis: correctness, resolver and its country, censorship.
DnsReport dnsAnalysis();

/// The "Resolver" row: country and provider of the resolver.
Verdict resolverVerdict(const DnsReport& report);

/// Whether the direct and the VPN path use different resolvers.
Verdict splitDnsCheck(const NetworkState& network);

}   // namespace net
