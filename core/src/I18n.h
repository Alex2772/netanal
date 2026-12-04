#pragma once

#include <array>

#include <AUI/Common/AString.h>
#include <AUI/i18n/AI18n.h>

/// The language of the texts. The catalogs are lang/<code>.lang, compiled into every executable as ":lang/<code>.lang";
/// the keys are the English strings of the sources, so a missing entry shows English.
namespace net::i18n {

/// Codes of the catalogs, the default one first.
inline constexpr auto LANGUAGES = std::to_array<AStringView>({ "en-US", "ru-RU", "zh-CN" });

/// The catalog for `code`: its own if there is one, otherwise the one of its language group ("zh-TW" -> "zh-CN"),
/// otherwise the default one.
AString catalogFor(AStringView code);

/// The locale of the system ("ru-RU"); the default catalog's code if it cannot be told.
AString systemLanguage();

/// Shows the texts in the language of `code` (see catalogFor) from now on.
void setLanguage(AStringView code);

/// The active catalog's code.
AString language();

/// `key` in the current language, `key` itself if the catalog has no entry. The same as "key"_i18n, for the strings
/// that are not literals: formatted ones and the names in data tables.
AString text(AStringView key);

/// The language in its own words ("English", "Русский", "简体中文"): understandable whatever the current language is.
AString nativeName(AStringView code);

}   // namespace net::i18n
