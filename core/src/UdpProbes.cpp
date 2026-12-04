#include <algorithm>
#include <thread>

#include "I18n.h"
#include "ProbeUtil.h"
#include "Probes.h"
#include "Region.h"
#include "Socket.h"

namespace net {

using namespace detail;

namespace {

AVector<std::byte> stunRequest() {
    AVector<std::byte> packet = { std::byte(0x00), std::byte(0x01), std::byte(0x00), std::byte(0x00),
                                  std::byte(0x21), std::byte(0x12), std::byte(0xA4), std::byte(0x42) };
    for (int i = 0; i < 12; ++i) {
        packet << std::byte(std::uniform_int_distribution<int>(0, 255)(rng()));
    }
    return packet;
}

AVector<std::byte> ntpRequest() {
    AVector<std::byte> packet(48, std::byte(0));
    packet[0] = std::byte(0x1B);   // client, mode 3
    return packet;
}

AVector<std::byte> payloadFor(UdpKind kind) {
    switch (kind) {
        case UdpKind::STUN:
            return stunRequest();
        case UdpKind::NTP:
            return ntpRequest();
        case UdpKind::DNS:
            return dnsQuery("example.com");
    }
    return {};
}

/// The targets of a region; the names are English and shown in the current language.
using Targets = PerZone<AVector<UdpTarget>>;

const Targets& targets() {
    using enum region::Region;
    static const auto TABLE = std::to_array<Targets>({
      // Russia
      {
        AVector<UdpTarget> {
            { .name = "STUN Sipnet", .host = "stun.sipnet.ru", .port = 3478, .kind = UdpKind::STUN },
            { .name = "NTP VNIIFTRI", .host = "ntp1.vniiftri.ru", .port = 123, .kind = UdpKind::NTP },
            { .name = "Yandex DNS", .host = "77.88.8.8", .port = 53, .kind = UdpKind::DNS },
        },
        AVector<UdpTarget> {
            { .name = "STUN Cloudflare", .host = "stun.cloudflare.com", .port = 3478, .kind = UdpKind::STUN },
            { .name = "NTP Google", .host = "time.google.com", .port = 123, .kind = UdpKind::NTP },
            { .name = "DNS Cloudflare", .host = "1.1.1.1", .port = 53, .kind = UdpKind::DNS },
        },
        {},
      },
      // China
      {
        AVector<UdpTarget> {
            { .name = "STUN Xiaomi", .host = "stun.miwifi.com", .port = 3478, .kind = UdpKind::STUN },
            { .name = "NTP Alibaba", .host = "ntp.aliyun.com", .port = 123, .kind = UdpKind::NTP },
            { .name = "AliDNS", .host = "223.5.5.5", .port = 53, .kind = UdpKind::DNS },
        },
        AVector<UdpTarget> {
            { .name = "STUN Cloudflare", .host = "stun.cloudflare.com", .port = 3478, .kind = UdpKind::STUN },
            { .name = "NTP Cloudflare", .host = "time.cloudflare.com", .port = 123, .kind = UdpKind::NTP },
            { .name = "DNS Cloudflare", .host = "1.1.1.1", .port = 53, .kind = UdpKind::DNS },
        },
        {},
      },
      // International
      {
        AVector<UdpTarget> {
            { .name = "STUN Cloudflare", .host = "stun.cloudflare.com", .port = 3478, .kind = UdpKind::STUN },
            { .name = "NTP Cloudflare", .host = "time.cloudflare.com", .port = 123, .kind = UdpKind::NTP },
            { .name = "DNS Cloudflare", .host = "1.1.1.1", .port = 53, .kind = UdpKind::DNS },
        },
        AVector<UdpTarget> {
            { .name = "STUN Google", .host = "stun.l.google.com", .port = 3478, .kind = UdpKind::STUN },
            { .name = "NTP Google", .host = "time.google.com", .port = 123, .kind = UdpKind::NTP },
            { .name = "DNS Google", .host = "8.8.8.8", .port = 53, .kind = UdpKind::DNS },
        },
        {},
      },
    });
    static_assert(TABLE.size() == region::REGIONS.size());
    return TABLE[size_t(region::current())];
}

}   // namespace

std::span<const UdpTarget> udpTargets(Zone zone) { return targets()[zone]; }

UdpProbeResult udpProbe(const UdpTarget& target, std::chrono::milliseconds timeout, int attempts) {
    UdpProbeResult r { .name = i18n::text(target.name), .host = AString(target.host), .port = target.port };
    auto ip = resolveIpv4(target.host);
    if (auto* failure = std::get_if<Failure>(&ip)) {
        r.error = "DNS: {}"_format(failure->error);
        return r;
    }
    r.ip = std::get<AString>(ip);
    AVector<double> rtts;
    for (int i = 0; i < attempts; ++i) {
        ++r.sent;
        if (auto reply = udpExchange(r.ip, target.port, payloadFor(target.kind), timeout);
            auto* ok = std::get_if<UdpReply>(&reply)) {
            rtts << ok->rtt.count();
            ++r.received;
        }
        std::this_thread::sleep_for(50ms);
    }
    r.loss = round1(double(r.sent - r.received) * 100 / r.sent);
    if (rtts.empty()) {
        r.loss = 100;
        r.error = "no reply"_i18n;
        return r;
    }
    double sum = 0;
    for (auto v : rtts) {
        sum += v;
    }
    r.rtt = round1(sum / double(rtts.size()));
    r.rttMin = round1(*std::ranges::min_element(rtts));
    r.rttMax = round1(*std::ranges::max_element(rtts));
    return r;
}

UdpZoneResult udpZoneTest(Zone zone) {
    const auto targets = udpTargets(zone);
    if (targets.empty()) {
        return UdpZoneFailed { .error = "no targets"_i18n };
    }
    AVector<UdpProbeResult> results;
    for (const auto& t : targets) {
        results << udpProbe(t);
    }
    AVector<double> rtts;
    AVector<uint16_t> ports;
    int sent = 0, received = 0;
    for (const auto& r : results) {
        sent += r.sent;
        received += r.received;
        if (r.rtt) {
            rtts << *r.rtt;
            if (!ports.contains(r.port)) {
                ports << r.port;
            }
        }
    }
    if (rtts.empty()) {
        return UdpZoneFailed { .error = "UDP does not answer"_i18n, .results = std::move(results) };
    }
    std::ranges::sort(ports);
    double sum = 0;
    for (auto v : rtts) {
        sum += v;
    }
    return UdpZoneOk { .rtt = round1(sum / double(rtts.size())),
                       .loss = round1(sent ? double(sent - received) * 100 / sent : 100),
                       .ports = std::move(ports),
                       .results = std::move(results) };
}

}   // namespace net
