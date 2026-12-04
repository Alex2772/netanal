#pragma once

#include <array>

#include <AUI/Common/AOptional.h>
#include <AUI/Common/AString.h>

/// Whose sites are checked. Follows the language (Russian speakers get the lists of Russia, Chinese speakers those of
/// China); everybody else gets the international lists.
namespace net::region {

enum class Region { RUSSIA, CHINA, INTERNATIONAL };

inline constexpr auto REGIONS = std::to_array({ Region::RUSSIA, Region::CHINA, Region::INTERNATIONAL });

Region current();

/// Stops following the language.
void set(Region region);

/// "ru" / "cn" / "intl": the id in settings.json.
AStringView id(Region region);

/// The region of `id`; empty if there is none.
AOptional<Region> fromId(AStringView id);

/// The region of the speakers of `languageCode` (a locale or a catalog code, see i18n::catalogFor).
Region forLanguage(AStringView languageCode);

/// "Russia" / "China" / "International" in the current language.
AString name(Region region);

/// Whether a split DNS is set up as it should be: the direct line resolves in the country of the region and the VPN
/// line elsewhere. In the international lists any two different countries will do.
bool splitDnsHealthy(AStringView directCountry, AStringView vpnCountry);

}   // namespace net::region
