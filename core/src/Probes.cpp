#include "Probes.h"

#include <algorithm>
#include <future>
#include <memory>
#include <regex>
#include <thread>

#include "Http.h"
#include "I18n.h"
#include "Platform.h"
#include "ProbeUtil.h"
#include "Region.h"
#include "Shell.h"
#include "Socket.h"

namespace net {

using namespace detail;

namespace {

using Clock = std::chrono::steady_clock;

std::variant<Speed, Failure> speedOnce(AStringView url, std::chrono::milliseconds duration, int workers,
                                       std::chrono::milliseconds timeout) {
    std::atomic<size_t> total = 0;
    const auto start = Clock::now();
    const auto deadline = start + duration;
    {
        AVector<std::jthread> threads;
        for (int i = 0; i < workers; ++i) {
            threads << std::jthread([&] { download(url, deadline, timeout, total); });
        }
    }
    const double seconds = std::chrono::duration<double>(Clock::now() - start).count();
    const size_t bytes = total;
    if (seconds <= 0 || bytes < 500'000) {
        return Failure { "too little data"_i18n };
    }
    return Speed { .mbps = round1(double(bytes) * 8 / (seconds * 1'000'000)),
                   .bytes = bytes,
                   .seconds = std::round(seconds * 100) / 100 };
}

// ---- endpoints of the regions -----------------------------------------------------------------------------------

/// A file to download in the domestic zone, services that echo the client's IP, and a host of every zone whose
/// path (direct or through the tunnel) is probed.
struct Endpoints {
    AVector<AStringView> domesticSpeed;
    AVector<AStringView> domesticEcho;
    AVector<AStringView> blockedEcho;
    AStringView domesticProbe;
    AStringView foreignProbe;
    AStringView blockedProbe;
};

const Endpoints& endpoints() {
    using enum region::Region;
    static const auto TABLE = std::to_array<Endpoints>({
      // Russia
      { .domesticSpeed = { "https://mirror.yandex.ru/ubuntu/dists/jammy/Contents-amd64.gz" },
        .domesticEcho = { "https://ip.mail.ru/", "https://check-host.net/ip" },
        // ipify is not blocked, so a VPN that tunnels only the blocked resources sends it directly. Cloudflare's
        // trace on a blocked site follows the same path as the site itself.
        .blockedEcho = { "https://meduza.io/cdn-cgi/trace", "https://signal.org/cdn-cgi/trace",
                         "https://medium.com/cdn-cgi/trace" },
        .domesticProbe = "ya.ru",
        .foreignProbe = "cloudflare.com",
        .blockedProbe = "instagram.com" },
      // China
      { .domesticSpeed = { "https://mirrors.tuna.tsinghua.edu.cn/ubuntu/dists/jammy/Contents-amd64.gz",
                           "https://mirrors.aliyun.com/ubuntu/dists/jammy/Contents-amd64.gz" },
        .domesticEcho = { "https://myip.ipip.net", "https://ddns.oray.com/checkip" },
        .blockedEcho = { "https://discord.com/cdn-cgi/trace", "https://chatgpt.com/cdn-cgi/trace",
                         "https://medium.com/cdn-cgi/trace" },
        .domesticProbe = "baidu.com",
        .foreignProbe = "microsoft.com",
        .blockedProbe = "google.com" },
      // International
      { .domesticSpeed = { "https://speed.cloudflare.com/__down?bytes=250000000" },
        .domesticEcho = { "https://api.ipify.org?format=json", "https://www.cloudflare.com/cdn-cgi/trace" },
        .blockedEcho = { "https://signal.org/cdn-cgi/trace", "https://medium.com/cdn-cgi/trace",
                         "https://proton.me/cdn-cgi/trace" },
        .domesticProbe = "cloudflare.com",
        .foreignProbe = "bbc.com",
        .blockedProbe = "signal.org" },
    });
    static_assert(TABLE.size() == region::REGIONS.size());
    return TABLE[size_t(region::current())];
}

}   // namespace

std::span<const NamedServer> dnsServers() {
    using enum region::Region;
    static constexpr auto PUBLIC = std::to_array<NamedServer>({
      { .name = "Cloudflare", .address = "1.1.1.1" },
      { .name = "Cloudflare-2", .address = "1.0.0.1" },
      { .name = "Google", .address = "8.8.8.8" },
      { .name = "Google-2", .address = "8.8.4.4" },
      { .name = "Quad9", .address = "9.9.9.9" },
    });
    static constexpr auto WITH_YANDEX = std::to_array<NamedServer>({
      { .name = "Cloudflare", .address = "1.1.1.1" },
      { .name = "Cloudflare-2", .address = "1.0.0.1" },
      { .name = "Google", .address = "8.8.8.8" },
      { .name = "Google-2", .address = "8.8.4.4" },
      { .name = "Quad9", .address = "9.9.9.9" },
      { .name = "Yandex DNS", .address = "77.88.8.8" },
    });
    static constexpr auto WITH_CHINESE = std::to_array<NamedServer>({
      { .name = "AliDNS", .address = "223.5.5.5" },
      { .name = "DNSPod", .address = "119.29.29.29" },
      { .name = "114DNS", .address = "114.114.114.114" },
      { .name = "Cloudflare", .address = "1.1.1.1" },
      { .name = "Google", .address = "8.8.8.8" },
      { .name = "Quad9", .address = "9.9.9.9" },
    });
    switch (region::current()) {
        case RUSSIA:
            return WITH_YANDEX;
        case CHINA:
            return WITH_CHINESE;
        case INTERNATIONAL:
            return PUBLIC;
    }
    return PUBLIC;
}

AVector<AStringView> speedEndpoints(Zone zone) {
    if (zone == Zone::DOMESTIC) {
        return endpoints().domesticSpeed;
    }
    return { "https://cachefly.cachefly.net/100mb.test", "https://proof.ovh.net/files/100Mb.dat" };
}

AVector<AStringView> echoServers(Zone zone) {
    switch (zone) {
        case Zone::DOMESTIC:
            return endpoints().domesticEcho;
        case Zone::FOREIGN:
            return { "https://api.ipify.org?format=json", "https://ifconfig.me/ip" };
        case Zone::BLOCKED:
            return endpoints().blockedEcho;
    }
    return {};
}

AStringView zoneProbeHost(Zone zone) {
    switch (zone) {
        case Zone::DOMESTIC:
            return endpoints().domesticProbe;
        case Zone::FOREIGN:
            return endpoints().foreignProbe;
        case Zone::BLOCKED:
            return endpoints().blockedProbe;
    }
    return {};
}

std::variant<Resolved, Failure> resolveHost(AStringView host, std::chrono::milliseconds timeout) {
    auto promise = std::make_shared<std::promise<std::variant<AVector<AString>, Failure>>>();
    auto future = promise->get_future();
    const auto start = Clock::now();
    std::thread([promise, host = AString(host)] { promise->set_value(resolveAll(host)); }).detach();
    if (future.wait_for(timeout) != std::future_status::ready) {
        return Failure { "DNS timeout"_i18n };
    }
    auto result = future.get();
    if (auto* failure = std::get_if<Failure>(&result)) {
        return *failure;
    }
    return Resolved { .ips = std::get<AVector<AString>>(std::move(result)),
                      .rtt = std::chrono::duration_cast<Ms>(Clock::now() - start) };
}

std::variant<Ms, Failure> tcpTest(AStringView host, uint16_t port, AOptional<AString> ip,
                                  std::chrono::milliseconds timeout) {
    auto result = tcpConnect(ip ? AStringView(*ip) : host, port, timeout);
    if (auto* failure = std::get_if<Failure>(&result)) {
        return *failure;
    }
    return std::get<TcpConnected>(result).rtt;
}

std::variant<AOptional<int>, Failure> pingTest(AStringView host, std::chrono::milliseconds timeout) {
    const auto out = runRaw(platform::pingCommand(host, timeout), timeout + 2s).toStdString();
    // Russian, English and Chinese ping
    static const std::regex TIME(
        R"(время[=<]\s*(\d+)\s*мс|time[=<]\s*(\d+)(?:\.\d+)?\s*ms|时间[=<]\s*(\d+)(?:\.\d+)?\s*ms)",
        std::regex::icase);
    std::smatch m;
    if (std::regex_search(out, m, TIME)) {
        const auto milliseconds = m[1].matched ? m[1] : m[2].matched ? m[2] : m[3];
        return AOptional<int>(std::stoi(milliseconds.str()));
    }
    if (std::regex_search(out, std::regex("TTL=|ttl=", std::regex::icase))) {
        return AOptional<int>();
    }
    return Failure { "no reply"_i18n };
}

std::variant<Speed, Failure> speedTest(std::span<const AStringView> urls, std::chrono::milliseconds duration,
                                       int workers, std::chrono::milliseconds timeout) {
    std::variant<Speed, Failure> last = Failure { "no URL"_i18n };
    for (auto url : urls) {
        last = speedOnce(url, duration, workers, timeout);
        if (std::holds_alternative<Speed>(last)) {
            break;
        }
    }
    return last;
}

SiteResult runSiteTest(Zone zone, const Site& site, std::chrono::milliseconds timeout) {
    const auto host = hostOf(site.url);
    auto dns = resolveHost(host, timeout);
    if (auto* failure = std::get_if<Failure>(&dns)) {
        // DNS did not answer: nothing more to test for this site
        return { .zone = zone,
                 .name = site.name,
                 .host = host,
                 .url = site.url,
                 .dns = dns,
                 .tcp = *failure,
                 .http = HttpFailed { .error = failure->error },
                 .httpDirect = HttpFailed { .error = failure->error } };
    }
    // IPv4 for an honest TCP ping without a second DNS lookup
    const auto& ips = std::get<Resolved>(dns).ips;
    AOptional<AString> ip;
    if (auto it = std::ranges::find_if(ips, [](const AString& i) { return !i.contains(":"); }); it != ips.end()) {
        ip = *it;
    }
    return { .zone = zone,
             .name = site.name,
             .host = host,
             .url = site.url,
             .dns = dns,
             .tcp = tcpTest(host, 443, ip, std::min<std::chrono::milliseconds>(timeout, 3500ms)),
             .http = httpTest(site.url, true, timeout),
             .httpDirect = httpTest(site.url, false, timeout) };
}

}   // namespace net
