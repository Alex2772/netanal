#pragma once

#include <array>

#include <AUI/Common/AColor.h>

#include "I18n.h"
#include "MainWindow.h"
#include "Theme.h"
#include "widgets/Palette.h"

/// Tables and helpers shared by the MainWindow sources.
namespace main_window {

using widgets::rgb;

struct StatusSpec {
    Sid id;
    /// Label in the summary list; English, shown in the current language.
    AStringView label;
    /// Row on a dashboard card; empty if the item has no row.
    AStringView row;
};

inline constexpr auto STATUS_SPECS = std::to_array<StatusSpec>({
  { .id = Sid::VPN, .label = "VPN / tunnel", .row = "Tunnel" },
  { .id = Sid::ROUTE, .label = "Routing", .row = "Mode" },
  { .id = Sid::PROXY, .label = "System proxy", .row = "Proxy" },
  { .id = Sid::CACHE, .label = "DNS cache", .row = "Cache" },
  { .id = Sid::WINSOCK, .label = "Winsock (LSP)", .row = "" },
  { .id = Sid::ADAPTERS, .label = "Virtual adapters", .row = "Adapters" },
  { .id = Sid::DNS_LIVE, .label = "DNS (direct)", .row = "Resolving" },
  { .id = Sid::RESOLVER, .label = "DNS resolver", .row = "Resolver" },
  { .id = Sid::SPLIT_DNS, .label = "Split DNS", .row = "Split DNS" },
  { .id = Sid::CENSORSHIP, .label = "DNS filtering", .row = "Filtering" },
  { .id = Sid::VPN_QUALITY, .label = "VPN quality", .row = "Quality" },
  { .id = Sid::SPLIT, .label = "Split tunneling", .row = "Split" },
  { .id = Sid::DIAGNOSIS, .label = "VPN diagnosis", .row = "Diagnosis" },
});
static_assert(STATUS_SPECS.size() == size_t(Sid::COUNT));

constexpr const StatusSpec& spec(Sid id) { return STATUS_SPECS[size_t(id)]; }

/// The label of the item in the summary list, in the current language.
inline AString label(Sid id) { return net::i18n::text(spec(id).label); }

/// The row of the item on a dashboard card, in the current language; empty if it has none.
inline AString row(Sid id) { return net::i18n::text(spec(id).row); }

/// Zones of the UDP card: UDP is not checked for the blocked one.
inline constexpr auto UDP_ZONES = std::to_array({ net::Zone::DOMESTIC, net::Zone::FOREIGN });

inline const net::Verdict PENDING = { .value = "…" };

inline AString geoCountry(const AOptional<net::Geo>& geo) {
    if (!geo || geo->country.empty()) {
        return {};
    }
    return geo->countryCode.empty() ? geo->country : geo->countryCode;
}

inline AColor monitorColor(const AOptional<net::MonitorResult>& result) {
    if (!result) {
        return theme::MONITOR_OFF;
    }
    switch (result->state) {
        case net::MonitorState::OK:
            return theme::textColor(net::Severity::OK);
        case net::MonitorState::SUSPECT:
            return theme::textColor(net::Severity::WARN);
        case net::MonitorState::BAD:
            return theme::textColor(net::Severity::BAD);
        case net::MonitorState::OFF:
            break;
    }
    return theme::MONITOR_OFF;
}

}   // namespace main_window
