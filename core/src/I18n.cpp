#include "I18n.h"

#include <algorithm>

#include <AUI/Url/AUrl.h>

#include "Platform.h"

namespace net::i18n {

namespace {

AString& current() {
    // the system language until setLanguage
    static AString language = catalogFor(systemLanguage());
    return language;
}

}   // namespace

AString catalogFor(AStringView code) {
    const auto wanted = AString(code.substr(0, 5)).lowercase();
    const auto same = [&](AStringView language) { return AStringView(language).lowercase() == wanted; };
    if (auto it = std::ranges::find_if(LANGUAGES, same); it != LANGUAGES.end()) {
        return AString(*it);
    }
    const auto group = AStringView(wanted).substr(0, 2);
    const auto ofGroup = [&](AStringView language) { return AStringView(language).substr(0, 2) == group; };
    if (auto it = std::ranges::find_if(LANGUAGES, ofGroup); it != LANGUAGES.end()) {
        return AString(*it);
    }
    return AString(LANGUAGES.front());
}

AString systemLanguage() { return platform::userLanguage(); }

void setLanguage(AStringView code) {
    const auto catalog = catalogFor(code);
    AI18n::inst().loadFromStream(AUrl(":lang/{}.lang"_format(catalog)).open());
    current() = catalog;
}

AString language() { return current(); }

AString text(AStringView key) {
    const auto& catalog = AI18n::inst().getLangData();
    if (auto entry = catalog.find(AString(key)); entry != catalog.end()) {
        return entry->second;
    }
    return AString(key);
}

AString nativeName(AStringView code) {
    const auto catalog = catalogFor(code);
    if (catalog == "ru-RU") {
        return "\u0420\u0443\u0441\u0441\u043a\u0438\u0439";
    }
    if (catalog == "zh-CN") {
        return "\u7b80\u4f53\u4e2d\u6587";
    }
    return "English";
}

}   // namespace net::i18n
