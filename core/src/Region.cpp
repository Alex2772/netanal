#include "Region.h"

#include "I18n.h"

namespace net::region {

namespace {

AOptional<Region>& chosen() {
    static AOptional<Region> chosen;
    return chosen;
}

constexpr char lower(char c) { return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c; }

constexpr bool startsWithGroup(AStringView language, AStringView group) {
    return language.size() >= 2 && lower(language[0]) == group[0] && lower(language[1]) == group[1];
}

/// "Russia" as the geo databases spell it; "Chinese" would do as well, so the whole name is not compared.
bool isCountry(AStringView country, AStringView prefix) {
    return AString(country).lowercase().startsWith(AString(prefix));
}

}   // namespace

Region current() { return chosen().valueOr(forLanguage(i18n::language())); }

void set(Region region) { chosen() = region; }

AStringView id(Region region) {
    switch (region) {
        case Region::RUSSIA:
            return "ru";
        case Region::CHINA:
            return "cn";
        case Region::INTERNATIONAL:
            return "intl";
    }
    return {};
}

AOptional<Region> fromId(AStringView regionId) {
    for (auto region : REGIONS) {
        if (id(region) == regionId) {
            return region;
        }
    }
    return std::nullopt;
}

Region forLanguage(AStringView languageCode) {
    if (startsWithGroup(languageCode, "ru")) {
        return Region::RUSSIA;
    }
    if (startsWithGroup(languageCode, "zh")) {
        return Region::CHINA;
    }
    return Region::INTERNATIONAL;
}

AString name(Region region) {
    switch (region) {
        case Region::RUSSIA:
            return "Russia"_i18n;
        case Region::CHINA:
            return "China"_i18n;
        case Region::INTERNATIONAL:
            return "International"_i18n;
    }
    return {};
}

bool splitDnsHealthy(AStringView directCountry, AStringView vpnCountry) {
    switch (current()) {
        case Region::RUSSIA:
            return isCountry(directCountry, "russ") && !isCountry(vpnCountry, "russ");
        case Region::CHINA:
            return isCountry(directCountry, "china") && !isCountry(vpnCountry, "china");
        case Region::INTERNATIONAL:
            return !directCountry.empty() && directCountry != vpnCountry;
    }
    return false;
}

}   // namespace net::region
