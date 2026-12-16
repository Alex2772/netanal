#include <algorithm>
#include <cstdlib>
#include <ranges>
#include <regex>

#include <AUI/Common/AMap.h>

#include <windows.h>

#include <AUI/Common/AByteBuffer.h>
#include <AUI/IO/AFileInputStream.h>

#include "I18n.h"
#include "Shell.h"
#include "System.h"
#include "Wide.h"

namespace net {

namespace {

constexpr AStringView HOSTS_PATH = R"(C:\Windows\System32\drivers\etc\hosts)";

/// A value of the PowerShell properties with the English word the interface shows it as. Windows PowerShell 5.1
/// prints enumerations as numbers, PowerShell 7 as names: both are listed.
const AMap<AString, AStringView> SERVICE_STATUS = {
    { "1", "Stopped" },    { "Stopped", "Stopped" },      { "2", "Starting" }, { "StartPending", "Starting" },
    { "3", "Stopping" },   { "StopPending", "Stopping" }, { "4", "Running" },  { "Running", "Running" },
    { "5", "Continuing" }, { "ContinuePending", "Continuing" },
    { "6", "Pausing" },    { "PausePending", "Pausing" }, { "7", "Paused" },   { "Paused", "Paused" },
};
const AMap<AString, AStringView> SERVICE_START_TYPES = {
    { "0", "Boot" },     { "Boot", "Boot" },      { "1", "System" }, { "System", "System" },
    { "2", "Auto" },     { "Automatic", "Auto" }, { "3", "Manual" }, { "Manual", "Manual" },
    { "4", "Disabled" }, { "Disabled", "Disabled" },
};
const AMap<AString, AStringView> FIREWALL_PROFILE = {
    { "Domain", "Domain" }, { "Private", "Private" }, { "Public", "Public" }, { "Any", "Any" },
};
const AMap<AString, AStringView> FIREWALL_ACTION = {
    { "Allow", "Allow" }, { "Block", "Block" }, { "NotConfigured", "Not configured" },
};
const AMap<AString, AStringView> FIREWALL_DIRECTION = { { "Inbound", "Inbound" }, { "Outbound", "Outbound" } };
const AMap<AString, AStringView> FIREWALL_ENABLED = { { "True", "Yes" }, { "False", "No" } };

/// Value or comma-separated list translated by the dictionary, in the current language.
AString translate(const AString& value, const AMap<AString, AStringView>& mapping) {
    AString result;
    for (const auto& part : value.split(',')) {
        auto key = AString(part.trim());
        if (key.empty()) {
            continue;
        }
        if (!result.empty()) {
            result += ", ";
        }
        auto it = mapping.find(key);
        result += it != mapping.end() ? i18n::text(it->second) : key;
    }
    return result;
}

/// JSON value as text, the way Python's str() would show it.
AString str(const AJson& json) {
    if (json.isString()) {
        return json.asString();
    }
    if (json.isBool()) {
        return json.asBool() ? "True" : "False";
    }
    if (json.isInt()) {
        return AString::number(json.asInt());
    }
    if (json.isNumber()) {
        return AString::number(json.asNumber());
    }
    if (json.isNull() || json.isEmpty()) {
        return "";
    }
    return AJson::toString(json);
}

AString field(const AJson& object, const AString& key) {
    if (!object.isObject()) {
        return {};
    }
    if (auto item = object.asObject().contains(key)) {
        return str(item->second);
    }
    return {};
}

/// ConvertTo-Json returns an object for one item and an array for many.
AVector<AJson> items(const AOptional<AJson>& json) {
    if (!json) {
        return {};
    }
    if (json->isArray()) {
        return AVector<AJson>(json->asArray().begin(), json->asArray().end());
    }
    return { *json };
}

AOptional<AString> registryValue(HKEY root, AStringView path, AStringView name) {
    DWORD type = 0;
    DWORD size = 0;
    const auto wpath = platform::widen(path);
    const auto wname = platform::widen(name);
    if (RegGetValueW(root, wpath.c_str(), wname.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_DWORD, &type, nullptr, &size) !=
        ERROR_SUCCESS) {
        return std::nullopt;
    }
    AVector<std::byte> buffer(size);
    if (RegGetValueW(root, wpath.c_str(), wname.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_DWORD, &type, buffer.data(),
                     &size) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    if (type == REG_DWORD) {
        return AString::number(*reinterpret_cast<const DWORD*>(buffer.data()));
    }
    return platform::narrow(reinterpret_cast<const wchar_t*>(buffer.data()));
}

Section collectAdapters(const NetworkState& network) {
    Table table { .name = "Network adapters (ipconfig /all)"_i18n,
                  .columns = { "Name"_i18n, "Description"_i18n, "IPv4", "Gateway"_i18n, "DNS", "State"_i18n, "DHCP" } };
    for (const auto& a : network.adapters) {
        table.rows << AVector<AString> { a.name, a.desc, a.ipv4, a.gateway, join(a.dns, ", "), a.status,
                                         a.dhcp };
    }
    return { .title = "Adapters"_i18n,
             .tables = { std::move(table) },
             .text = network.adaptersText.empty() ? "[ipconfig /all: empty]"_i18n : network.adaptersText };
}

Section collectDns(SystemSnapshot& snapshot) {
    Section section { .title = "DNS" };
    if (auto g = psJson("Get-DnsClientGlobalSetting | ConvertTo-Json -Compress")) {
        Table global { .name = "DNS client global settings"_i18n, .columns = { "Parameter"_i18n, "Value"_i18n } };
        for (AString key : { "UseSuffixSearchList", "SuffixSearchList", "DevolutionLevel", "UseDevolution" }) {
            global.rows << AVector<AString> { key, field(*g, key) };
        }
        section.tables << std::move(global);
        Table doh { .name = "DNS over HTTPS (DoH)", .columns = { "Parameter"_i18n, "Value"_i18n } };
        if (g->isObject()) {
            if (auto d = g->asObject().contains("Doh"); d && d->second.isObject()) {
                for (const auto& [k, v] : d->second.asObject()) {
                    doh.rows << AVector<AString> { k, str(v) };
                }
            }
        }
        if (doh.rows.empty()) {
            doh.rows << AVector<AString> { "—", "not set"_i18n };
        }
        section.tables << std::move(doh);
    }

    Table nrpt { .name = "Name resolution policies (NRPT: VPN tools often break them)"_i18n,
                 .columns = { "Namespace", "NameServers", "Name"_i18n, "Secure" } };
    for (const auto& n : items(psJson("Get-DnsClientNrptPolicy | ConvertTo-Json -Compress"))) {
        nrpt.rows << AVector<AString> { field(n, "Namespace"), field(n, "NameServers"), field(n, "DisplayName"),
                                        field(n, "Secure") };
    }
    snapshot.nrptPolicies = nrpt.rows.size();
    if (nrpt.rows.empty()) {
        nrpt.rows << AVector<AString> { "—", "—", "—", "—" };
    }
    section.tables << std::move(nrpt);

    // the resolver cache: exactly what 'ipconfig /flushdns' clears
    const auto raw = runRaw({ "ipconfig", "/displaydns" });
    static const std::regex ELEVATION("elevation|повышени|администратор|提升|管理员", std::regex::icase);
    if (std::regex_search(raw.toStdString(), ELEVATION)) {
        snapshot.dnsCache = dns_cache::NeedsAdmin {};
        section.tables << Table { .name = "Resolver DNS cache (administrator rights needed)"_i18n,
                                  .columns = { "Name"_i18n, "IP (from cache)"_i18n },
                                  .rows = { { "—", "restart the program as administrator to see the cache"_i18n } } };
    } else {
        auto records = parseDisplayDns(raw);
        const auto suspicious = std::ranges::count_if(records, [](const CacheRecord& r) {
            return std::ranges::any_of(r.ips, [](const AString& ip) { return isSuspiciousCacheIp(ip); });
        });
        Table cache {
            .name = i18n::text("Resolver DNS cache: {} entries (suspicious: {}). Cleared by: ipconfig /flushdns")
                        .format(records.size(), suspicious),
            .columns = { "Name"_i18n, "IP (from cache)"_i18n },
        };
        for (const auto& r : records | std::views::take(40)) {
            cache.rows << AVector<AString> { r.name, join(r.ips, ", ") };
        }
        if (cache.rows.empty()) {
            cache.rows << AVector<AString> { "—", "the cache is empty"_i18n };
        }
        section.tables << std::move(cache);
        snapshot.dnsCache = std::move(records);
    }
    section.text = runRaw({ "netsh", "dns", "show", "global" });
    return section;
}

Section collectRoutes(const NetworkState& network) {
    Section section { .title = "Routes / MTU"_i18n, .text = network.routesText };
    const auto tunnelIps = tunnelInterfaceIps(network.adapters);
    Table defaults { .name = "Default routes (IPv4, sorted by metric)"_i18n,
                     .columns = { "Gateway"_i18n, "Interface"_i18n, "Metric"_i18n, "Type"_i18n } };
    for (const auto& r : defaultRoutes(network.routes)) {
        defaults.rows << AVector<AString> { r.gateway, r.iface, AString::number(r.metric),
                                            routeThroughTunnel(r, tunnelIps) ? "tunnel"_i18n : "physical"_i18n };
    }
    if (defaults.rows.empty()) {
        defaults.rows << AVector<AString> { "—", "—", "—", "—" };
    }
    section.tables << std::move(defaults);

    // /1../8 capture routes: how Amnezia and others make a full tunnel
    auto capture = tunnelTrafficFraction(network.routes, tunnelIps);
    if (!capture.routes.empty()) {
        std::ranges::sort(capture.routes, {}, [](const Route& r) { return maskToPrefix(r.mask).valueOr(99); });
        Table captured { .name = i18n::text("Capture routes through the tunnel (full tunnel, ~{:.0f}% of the "
                                          "addresses)")
                              .format(capture.fraction * 100),
                         .columns = { "Network"_i18n, "Interface"_i18n, "Metric"_i18n } };
        for (const auto& r : capture.routes) {
            captured.rows << AVector<AString> { "{}/{}"_format(r.network, maskToPrefix(r.mask).valueOr(0)),
                                                r.iface, AString::number(r.metric) };
        }
        section.tables << std::move(captured);
    }

    Table interfaces { .name = "IPv4 interfaces (metric / MTU, by Get-NetIPInterface)"_i18n,
                       .columns = { "Adapter"_i18n, "Metric"_i18n, "DHCP", "MTU" } };
    for (const auto& i : items(psJson("Get-NetIPInterface -AddressFamily IPv4 | Select-Object InterfaceAlias,"
                                      "InterfaceMetric,Dhcp,NlMtu | ConvertTo-Json -Compress"))) {
        interfaces.rows << AVector<AString> { field(i, "InterfaceAlias"), field(i, "InterfaceMetric"),
                                              field(i, "Dhcp"), field(i, "NlMtu") };
    }
    section.tables << std::move(interfaces);
    return section;
}

Section collectProxy(SystemSnapshot& snapshot) {
    constexpr AStringView KEY = R"(Software\Microsoft\Windows\CurrentVersion\Internet Settings)";
    Section section { .title = "Proxy"_i18n };
    Table wininet { .name = "System proxy (WinINET, registry HKCU)"_i18n,
                    .columns = { "Parameter"_i18n, "Value"_i18n } };
    for (AString name : { "ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect",
                          "MigrateProxy" }) {
        wininet.rows << AVector<AString> { name, registryValue(HKEY_CURRENT_USER, KEY, name).valueOr("") };
    }
    snapshot.proxy = {
        .enabled = registryValue(HKEY_CURRENT_USER, KEY, "ProxyEnable") == AString("1"),
        .server = registryValue(HKEY_CURRENT_USER, KEY, "ProxyServer").valueOr("?"),
        .pacUrl = registryValue(HKEY_CURRENT_USER, KEY, "AutoConfigURL").valueOr(""),
    };
    section.tables << std::move(wininet);
    section.text = runRaw({ "netsh", "winhttp", "show", "proxy" });

    Table env { .name = "Proxy from the environment variables"_i18n, .columns = { "Variable"_i18n, "Value"_i18n } };
    for (AString name : { "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy", "HTTP_PROXY",
                          "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY" }) {
        if (auto value = std::getenv(name.toStdString().c_str())) {
            env.rows << AVector<AString> { name, value };
        }
    }
    if (env.rows.empty()) {
        env.rows << AVector<AString> { "—", "not set"_i18n };
    }
    section.tables << std::move(env);
    return section;
}

Section collectHosts(SystemSnapshot& snapshot) {
    Table table { .name = "Active entries in hosts"_i18n, .columns = { "Row"_i18n } };
    try {
        const auto text = AString::fromUtf8(AByteBuffer::fromStream(AFileInputStream(APath(HOSTS_PATH))));
        for (const auto& line : lines(text)) {
            auto s = AString(line.trim(" \t\r"));
            if (!s.empty() && !s.startsWith("#")) {
                snapshot.hostsEntries << s;
                table.rows << AVector<AString> { s };
            }
        }
    } catch (const AException& e) {
        return {
            .title = "hosts",
            .tables = { table },
            .text = i18n::text("[could not read hosts: {}]").format(e.getMessage()),
        };
    }
    if (table.rows.empty()) {
        table.rows << AVector<AString> { "—" };
    }
    return { .title = "hosts", .tables = { std::move(table) }, .text = i18n::text("File: {}").format(HOSTS_PATH) };
}

/// PID -> process name from `tasklist /fo csv /nh`.
AVector<std::pair<AString, AString>> tasklist() {
    AVector<std::pair<AString, AString>> result;
    for (const auto& line : lines(runRaw({ "tasklist", "/fo", "csv", "/nh" }))) {
        auto parts = line.split("\",\"");
        if (parts.size() < 2) {
            continue;
        }
        result << std::pair { AString(parts[1].trim('"')), AString(parts[0].trim('"')) };
    }
    return result;
}

Section collectProcesses() {
    Section section { .title = "Processes / Services"_i18n };
    AMap<AString, AVector<AString>> seen;   // pid -> row
    for (const auto& [pid, name] : tasklist()) {
        if (containsAny(name, VPN_PROCESS_PATTERNS)) {
            seen[pid] = { pid, name, "" };
        }
    }
    for (const auto& p : items(psJson("Get-Process | Select-Object Id,ProcessName,Path | ConvertTo-Json -Compress"))) {
        const auto pid = field(p, "Id");
        const auto name = field(p, "ProcessName");
        const auto path = field(p, "Path");
        if (!containsAny(name, VPN_PROCESS_PATTERNS) && !containsAny(path, VPN_PROCESS_PATTERNS)) {
            continue;
        }
        if (auto it = seen.find(pid); it != seen.end()) {
            it->second[2] = path;
        } else {
            seen[pid] = { pid, name, path };
        }
    }
    Table processes { .name = "Running VPN and proxy processes"_i18n,
                      .columns = { "PID", "Process"_i18n, "Path"_i18n } };
    for (auto& [_, row] : seen) {
        processes.rows << row;
    }
    if (processes.rows.empty()) {
        processes.rows << AVector<AString> { "—", "—", "—" };
    }
    section.tables << std::move(processes);

    AVector<AStringView> servicePatterns(VPN_PROCESS_PATTERNS.begin(), VPN_PROCESS_PATTERNS.end());
    servicePatterns.insert(servicePatterns.end(), VPN_SERVICE_EXTRA_PATTERNS.begin(), VPN_SERVICE_EXTRA_PATTERNS.end());
    Table services { .name = "VPN tool services"_i18n,
                     .columns = { "Name"_i18n, "Display name"_i18n, "State"_i18n, "Start type"_i18n } };
    for (const auto& s : items(psJson("Get-Service | Select-Object Name,DisplayName,Status,StartType "
                                      "| ConvertTo-Json -Compress"))) {
        const auto name = field(s, "Name");
        const auto display = field(s, "DisplayName");
        if (!containsAny(name, servicePatterns) && !containsAny(display, servicePatterns)) {
            continue;
        }
        services.rows << AVector<AString> { name, display, translate(field(s, "Status"), SERVICE_STATUS),
                                            translate(field(s, "StartType"), SERVICE_START_TYPES) };
    }
    if (services.rows.empty()) {
        services.rows << AVector<AString> { "—", "—", "—", "—" };
    }
    section.tables << std::move(services);
    return section;
}

Section collectFirewall() {
    Section section { .title = "Firewall"_i18n };
    Table profiles { .name = "Firewall profiles"_i18n,
                     .columns = { "Profile"_i18n, "Enabled"_i18n, "Inbound default"_i18n, "Outbound default"_i18n } };
    for (const auto& p : items(psJson("Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,"
                                      "DefaultOutboundAction | ConvertTo-Json -Compress"))) {
        profiles.rows << AVector<AString> {
            translate(field(p, "Name"), FIREWALL_PROFILE),
            translate(field(p, "Enabled"), FIREWALL_ENABLED),
            translate(field(p, "DefaultInboundAction"), FIREWALL_ACTION),
            translate(field(p, "DefaultOutboundAction"), FIREWALL_ACTION),
        };
    }
    section.tables << std::move(profiles);

    Table rules { .name = "Firewall rules enabled, related to VPN"_i18n,
                  .columns = { "Rule name"_i18n, "Direction"_i18n, "Action"_i18n, "Profile"_i18n } };
    const auto enabledRules = psJson("Get-NetFirewallRule | Where-Object {$_.Enabled -eq 'True'} | "
                                     "Select-Object DisplayName,Direction,Action,Profile | ConvertTo-Json -Compress");
    for (const auto& r : items(enabledRules)) {
        const auto display = field(r, "DisplayName");
        if (!containsAny(display, VPN_PROCESS_PATTERNS)) {
            continue;
        }
        rules.rows << AVector<AString> { display, translate(field(r, "Direction"), FIREWALL_DIRECTION),
                                         translate(field(r, "Action"), FIREWALL_ACTION),
                                         translate(field(r, "Profile"), FIREWALL_PROFILE) };
    }
    if (rules.rows.empty()) {
        rules.rows << AVector<AString> { "—", "—", "—", "—" };
    }
    section.tables << std::move(rules);
    return section;
}

Section collectListeners() {
    AMap<AString, AString> pidName;
    for (const auto& [pid, name] : tasklist()) {
        pidName[pid] = name;
    }
    for (const auto& p : items(psJson("Get-Process | Select-Object Id,ProcessName | ConvertTo-Json -Compress"))) {
        pidName.try_emplace(field(p, "Id"), field(p, "ProcessName"));
    }
    Table table { .name = "Listening TCP ports (local proxies and services)"_i18n,
                  .columns = { "Local address:port"_i18n, "PID", "Process"_i18n } };
    for (const auto& line : lines(runRaw({ "netstat", "-ano", "-p", "tcp" }))) {
        if (!line.contains("LISTENING")) {
            continue;
        }
        auto parts = AString(line.trimDoubleSpace().trim()).split(' ');
        if (parts.size() < 5) {
            continue;
        }
        const auto& local = parts[1];
        const auto& pid = parts.last();
        if (!local.startsWith("127.0.0.1") && !local.startsWith("[::1]") && !local.startsWith("0.0.0.0")) {
            continue;
        }
        auto it = pidName.find(pid);
        table.rows << AVector<AString> { local, pid, it != pidName.end() ? it->second : "?" };
    }
    return { .title = "Ports (netstat)"_i18n, .tables = { std::move(table) } };
}

Section collectWinsock(SystemSnapshot& snapshot) {
    const auto catalog = runRaw({ "netsh", "winsock", "show", "catalog" });
    snapshot.winsock = parseWinsockCatalog(catalog);
    const auto base = baseLsp(snapshot.winsock);
    const auto third = thirdPartyLsp(snapshot.winsock);
    const auto ns = std::ranges::count_if(snapshot.winsock, [](const WinsockProvider& p) {
        const auto type = p.type.lowercase();
        return containsAny(type, { "пространств", "namespace", "命名空间" });
    });
    Section section { .title = "Winsock / TCP" };
    section.tables << Table {
        .name = "Winsock catalog: summary (netsh winsock reset restores the standard one)"_i18n,
        .columns = { "Metric"_i18n, "Value"_i18n },
        .rows = {
            { "Base providers (LSP)"_i18n, AString::number(base.size()) },
            { "Namespace providers"_i18n, AString::number(ns) },
            { "Third-party (not Microsoft)"_i18n, AString::number(third.size()) },
        },
    };
    if (!third.empty()) {
        Table t { .name = "Third-party LSP providers (reset by netsh winsock reset)"_i18n,
                  .columns = { "Type"_i18n, "Description"_i18n, "Path"_i18n } };
        for (const auto& p : third) {
            t.rows << AVector<AString> { p.type, p.desc, p.path };
        }
        section.tables << std::move(t);
    }
    section.text = "{}\n\n{}\n\n{}"_format(catalog, runRaw({ "netsh", "int", "tcp", "show", "global" }),
                                           runRaw({ "netsh", "interface", "tcp", "show", "heuristics" }));
    return section;
}

}   // namespace

NetworkState readNetworkState() {
    NetworkState state;
    state.adaptersText = runRaw({ "ipconfig", "/all" });
    state.routesText = runRaw({ "route", "print", "-4" });
    state.adapters = parseIpconfigAdapters(state.adaptersText);
    state.routes = parseRoutePrint(state.routesText);
    return state;
}

SystemSnapshot collectSystem() {
    SystemSnapshot snapshot;
    snapshot.network = readNetworkState();
    snapshot.sections << collectAdapters(snapshot.network);
    snapshot.sections << collectDns(snapshot);
    snapshot.sections << collectRoutes(snapshot.network);
    snapshot.sections << collectProxy(snapshot);
    snapshot.sections << collectHosts(snapshot);
    snapshot.sections << collectProcesses();
    snapshot.sections << collectFirewall();
    snapshot.sections << collectListeners();
    snapshot.sections << collectWinsock(snapshot);
    return snapshot;
}

}   // namespace net

