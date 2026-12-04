#pragma once

#include <array>
#include <span>

#include <AUI/Common/AOptional.h>
#include <AUI/Common/AString.h>
#include <AUI/Common/AVector.h>
#include <AUI/IO/APath.h>

namespace net {

/// The three groups of sites the online check goes through. "Domestic" is the country of the region (see Region.h):
/// with split tunneling it goes directly, the other two through the tunnel.
enum class Zone { DOMESTIC, FOREIGN, BLOCKED };

inline constexpr std::array ZONES = { Zone::DOMESTIC, Zone::FOREIGN, Zone::BLOCKED };

/// Zone name in the current language ("RU" / "Зарубежные" / "国内").
AString zoneName(Zone zone);

/// Zone name for narrow places (a table column).
AString zoneShortName(Zone zone);

/// Key of the zone's list in sites.json: "domestic" / "foreign" / "blocked"; for Russia the original program's keys,
/// so the file stays interchangeable with it.
AString zoneKey(Zone zone);

/// The zone of a key of sites.json, the original program's keys included; empty for an unknown one.
AOptional<Zone> zoneFromKey(AStringView key);

constexpr size_t zoneIndex(Zone zone) { return static_cast<size_t>(zone); }

/// Per-zone storage indexed by Zone.
template <typename T>
struct PerZone : std::array<T, ZONES.size()> {
    T& operator[](Zone zone) { return std::array<T, ZONES.size()>::operator[](zoneIndex(zone)); }
    const T& operator[](Zone zone) const { return std::array<T, ZONES.size()>::operator[](zoneIndex(zone)); }
};

struct Site {
    AString name;
    AString url;

    bool operator==(const Site&) const = default;
};

using SiteLists = PerZone<AVector<Site>>;

/// Built-in list of the current region; the names are in the current language.
AVector<Site> defaultSites(Zone zone);
SiteLists defaultSiteLists();

/// "https://www.ozon.ru/x" -> "www.ozon.ru"; the url itself if it has no host.
AString hostOf(AStringView url);

/// sites.json of the current region, next to the executable.
APath sitesFile();

/// Lists from sites.json; a missing or empty zone falls back to the built-in list.
SiteLists loadSiteLists(const APath& file = sitesFile());

/// Writes `{zone: [[name, url], ...]}`. Returns false if the file could not be written.
bool saveSiteLists(const SiteLists& lists, const APath& file = sitesFile());

/// Parses the sites.json text. Items are either [name, url] pairs or bare url strings.
SiteLists parseSiteLists(AStringView json);

}   // namespace net
