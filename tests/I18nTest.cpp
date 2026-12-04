#include <gtest/gtest.h>

#include <AUI/Common/AByteBuffer.h>
#include <AUI/IO/AFileInputStream.h>
#include <AUI/IO/APath.h>
#include <AUI/Util/ATokenizer.h>
#include <AUI/Util/kAUI.h>

#include <algorithm>
#include <regex>

#include "I18n.h"
#include "Region.h"
#include "Settings.h"
#include "Sites.h"

using namespace net;

namespace {

#ifndef NETANAL_SOURCE_DIR
#error NETANAL_SOURCE_DIR, the sources of the project, is defined for the Tests target
#endif

AString readAll(const APath& path) {
    return AString::fromUtf8(AByteBuffer::fromStream(AFileInputStream(path)));
}

/// The .cpp and .h files of `dir`, recursively.
AVector<APath> sources(const APath& dir) {
    AVector<APath> result;
    for (const auto& entry : dir.listDir()) {
        if (entry.isRegularFileExists() && (entry.endsWith(".cpp") || entry.endsWith(".h"))) {
            result << entry;
        } else if (!entry.isRegularFileExists() && entry.filename() != "build" && !entry.filename().startsWith(".")) {
            result << sources(entry);
        }
    }
    return result;
}

/// `text` without the comments: a "..."_i18n quoted in a comment is not a string of the program.
AString withoutComments(AStringView text) {
    AString result;
    for (size_t i = 0; i < text.length(); ++i) {
        if (text[i] == '"') {
            size_t end = i + 1;
            while (end < text.length() && (text[end] != '"' || text[end - 1] == '\\')) {
                ++end;
            }
            result += AStringView(text).substr(i, end - i + 1);
            i = end;
        } else if (AStringView(text).substr(i).startsWith("//")) {
            const auto end = text.find('\n', i);
            i = end == AStringView::npos ? text.length() : end;
        } else if (AStringView(text).substr(i).startsWith("/*")) {
            const auto end = text.find("*/", i);
            i = end == AStringView::npos ? text.length() : end + 1;
        } else {
            result += text[i];
        }
    }
    return result;
}

/// The C++ string literal `literal` as its characters: "\\"_i18n" and the rest of the quotes are gone.
AString literalText(AStringView literal) {
    auto body = AString(literal.substr(1, literal.length() - 2));
    AString result;
    for (size_t i = 0; i < body.length(); ++i) {
        if (body[i] == '\\' && i + 1 < body.length()) {
            switch (body[++i]) {
                case 'n':
                    result += '\n';
                    break;
                case 't':
                    result += '\t';
                    break;
                case 'u': {   // \uXXXX, as a code point
                    const auto hex = AStringView(body).substr(i + 1, 4);
                    const auto code = AString("0x" + AString(hex)).toInt().valueOr(0xFFFD);
                    i += 4;
                    auto byte = [&](int b) { result += char(b); };
                    if (code < 0x80) {
                        byte(code);
                    } else if (code < 0x800) {
                        byte(0xC0 | (code >> 6));
                        byte(0x80 | (code & 0x3F));
                    } else {
                        byte(0xE0 | (code >> 12));
                        byte(0x80 | ((code >> 6) & 0x3F));
                        byte(0x80 | (code & 0x3F));
                    }
                    break;
                }
                default:
                    result += body[i];
            }
        } else {
            result += body[i];
        }
    }
    return result;
}

/// The placeholders of a format string: "{}", "{:.1f}", "{0}"... in their order.
AVector<AString> placeholders(AStringView format) {
    AVector<AString> result;
    for (size_t i = format.find('{'); i != AStringView::npos; i = format.find('{', i + 1)) {
        if (auto end = format.find('}', i); end != AStringView::npos) {
            result << AString(format.substr(i, end - i + 1));
            i = end;
        }
    }
    return result;
}

/// A catalog as AI18n reads it: a key up to the first '=', the value up to the end of the line.
AMap<AString, AString> catalog(const APath& path) {
    ATokenizer t(std::make_unique<AFileInputStream>(path));
    AMap<AString, AString> result;
    for (;;) {
        try {
            if (t.readChar() == '#') {
                t.skipUntilUnescaped('\n');
                continue;
            }
            t.reverseByte();
            auto key = AString(t.readStringUntilUnescaped('='));
            auto value = AString(t.readStringUntilUnescaped('\n')).processEscapes();
            EXPECT_FALSE(key.empty()) << "an empty key in " << path.toStdString();
            EXPECT_FALSE(value.empty()) << "an empty value for " << key.toStdString();
            result[std::move(key)] = std::move(value);
        } catch (...) {
            return result;
        }
    }
}

/// Every string the sources hand to i18n::text or to "..."_i18n; the literals of one call are joined.
ASet<AString> stringsOfTheSources() {
    const std::string literal = "\"(?:[^\"\\\\]|\\\\.)*\"";
    const std::regex patterns[] = {
        std::regex("((?:" + literal + R"(\s*)+)_i18n)"),
        std::regex(R"(i18n::text\(\s*((?:)" + literal + R"(\s*)+)\s*\))"),
    };
    const std::regex each(literal);
    ASet<AString> result;
    for (const auto& dir : { "core/src", "src", "cli/src" }) {
        for (const auto& file : sources(APath(NETANAL_SOURCE_DIR) / dir)) {
            const auto text = withoutComments(readAll(file)).toStdString();
            for (const auto& pattern : patterns) {
                for (std::sregex_iterator it(text.begin(), text.end(), pattern), end; it != end; ++it) {
                    AString joined;
                    for (std::sregex_iterator lit((*it)[1].first, (*it)[1].second, each); lit != end; ++lit) {
                        joined += literalText(AString(lit->str()));
                    }
                    result << std::move(joined);
                }
            }
        }
    }
    return result;
}

}   // namespace

TEST(I18n, Catalogs) {
    const auto ru = catalog(APath(NETANAL_SOURCE_DIR) / "lang/ru-RU.lang");
    const auto zh = catalog(APath(NETANAL_SOURCE_DIR) / "lang/zh-CN.lang");
    ASSERT_FALSE(ru.empty());
    ASSERT_FALSE(zh.empty());
    // an entry that reads like its key is a brand name, which needs no entry
    for (const auto& [key, value] : ru) {
        EXPECT_NE(value, key) << "an entry that translates nothing, in ru-RU.lang: " << key.toStdString();
    }
    for (const auto& [key, value] : zh) {
        EXPECT_NE(value, key) << "an entry that translates nothing, in zh-CN.lang: " << key.toStdString();
    }
    // a translation keeps the placeholders of its key: the arguments are formatted the same way in every language
    for (const auto& [key, value] : ru) {
        EXPECT_EQ(placeholders(value), placeholders(key))
            << "the placeholders differ, in ru-RU.lang: " << key.toStdString();
    }
    for (const auto& [key, value] : zh) {
        EXPECT_EQ(placeholders(value), placeholders(key))
            << "the placeholders differ, in zh-CN.lang: " << key.toStdString();
    }
    // a blank line makes AI18n glue the next key to a newline
    for (const auto* name : { "ru-RU.lang", "zh-CN.lang" }) {
        const auto text = readAll(APath(NETANAL_SOURCE_DIR) / "lang" / name);
        EXPECT_FALSE(text.contains("\n\n")) << name << " has a blank line";
        EXPECT_FALSE(text.contains("\r")) << name << " has a CR line ending";
    }
}

TEST(I18n, SourcesAndCatalogs) {
    const auto ru = catalog(APath(NETANAL_SOURCE_DIR) / "lang/ru-RU.lang");
    const auto zh = catalog(APath(NETANAL_SOURCE_DIR) / "lang/zh-CN.lang");
    const auto strings = stringsOfTheSources();
    ASSERT_FALSE(strings.empty());
    // a string is translated at least in one of the catalogs; the other one shows the English key
    for (const auto& s : strings) {
        EXPECT_TRUE(ru.contains(s) || zh.contains(s)) << "no translation of " << s.toStdString();
    }
    // the other way round: a catalog entry whose string is nowhere in the sources is out of date
    AString sourcesText;
    for (const auto& dir : { "core/src", "src", "cli/src" }) {
        for (const auto& file : sources(APath(NETANAL_SOURCE_DIR) / dir)) {
            sourcesText += readAll(file);
            sourcesText += "\n";
        }
    }
    // a key is in the sources as one or more adjacent literals, or as a quoted name of a data table
    for (const auto& [key, value] : zh) {
        AString escaped;
        for (auto c : key) {
            escaped += c == '\n' ? "\\n" : c == '\t' ? "\\t" : c == '"' ? "\\\"" : AString(c);
        }
        const bool found = strings.contains(key) || sourcesText.contains("\"" + escaped + "\"") ||
                           sourcesText.contains(AString(key.substr(key.startsWith("\n") ? 2 : 0)));
        EXPECT_TRUE(found) << "in the catalogs, not in the sources: " << key.toStdString();
    }
}

TEST(I18n, CatalogsOfTheLanguages) {
    // the keys of the catalogs are the English strings: the English catalog needs no file of its own
    EXPECT_EQ(i18n::catalogFor("ru-RU"), "ru-RU");
    EXPECT_EQ(i18n::catalogFor("ru"), "ru-RU");
    EXPECT_EQ(i18n::catalogFor("RU-ru"), "ru-RU");
    EXPECT_EQ(i18n::catalogFor("zh-CN"), "zh-CN");
    EXPECT_EQ(i18n::catalogFor("zh-TW"), "zh-CN");
    EXPECT_EQ(i18n::catalogFor("zh-Hant-HK"), "zh-CN");
    EXPECT_EQ(i18n::catalogFor("en-GB"), "en-US");
    EXPECT_EQ(i18n::catalogFor("C"), "en-US");
    EXPECT_EQ(i18n::catalogFor(""), "en-US");
    EXPECT_EQ(i18n::nativeName("ru-RU"), "\u0420\u0443\u0441\u0441\u043a\u0438\u0439");
    EXPECT_EQ(i18n::nativeName("zh-CN"), "\u7b80\u4f53\u4e2d\u6587");
    EXPECT_EQ(i18n::nativeName("en-US"), "English");
}

TEST(I18n, Translations) {
    const auto original = i18n::language();
    AUI_DEFER { i18n::setLanguage(original); };
    // the catalogs are in the executable: the texts follow the language
    i18n::setLanguage("zh-CN");
    EXPECT_EQ(zoneName(Zone::FOREIGN).toStdString(), "\u56fd\u5916\u7f51\u7ad9");
    i18n::setLanguage("ru-RU");
    EXPECT_EQ(zoneName(Zone::FOREIGN).toStdString(), "\u0417\u0430\u0440\u0443\u0431\u0435\u0436\u043d\u044b\u0435");
    i18n::setLanguage("en-US");
    EXPECT_EQ(zoneName(Zone::FOREIGN), "Foreign sites");
    EXPECT_EQ(i18n::text("there is no such string"), "there is no such string");
}

TEST(I18n, RegionOfTheLanguage) {
    // the region follows the language until it is chosen
    region::set(region::Region::RUSSIA);
    EXPECT_EQ(region::current(), region::Region::RUSSIA);
    EXPECT_TRUE(region::splitDnsHealthy("Russia", "Netherlands"));
    EXPECT_FALSE(region::splitDnsHealthy("Netherlands", "Russia"));
    EXPECT_FALSE(region::splitDnsHealthy("Russia", "Russia"));
    region::set(region::Region::CHINA);
    EXPECT_TRUE(region::splitDnsHealthy("China", "Netherlands"));
    EXPECT_FALSE(region::splitDnsHealthy("Russia", "Netherlands"));
    region::set(region::Region::INTERNATIONAL);
    EXPECT_TRUE(region::splitDnsHealthy("Netherlands", "Russia"));
    EXPECT_TRUE(region::splitDnsHealthy("Russia", "Netherlands"));
    EXPECT_FALSE(region::splitDnsHealthy("Russia", "Russia"));
    region::set(region::forLanguage(i18n::language()));
    EXPECT_TRUE(region::forLanguage("ru-RU") == region::Region::RUSSIA);
    EXPECT_TRUE(region::forLanguage("zh-CN") == region::Region::CHINA);
    EXPECT_TRUE(region::forLanguage("en-US") == region::Region::INTERNATIONAL);
    EXPECT_TRUE(region::forLanguage("de-DE") == region::Region::INTERNATIONAL);
}

TEST(Settings, File) {
    const auto file = APath::workingDir() / "netanal-settings-test.json";
    AUI_DEFER { file.removeFile(); };
    const Settings settings { .language = "zh-TW", .region = "cn" };
    ASSERT_TRUE(saveSettings(settings, file));
    EXPECT_EQ(loadSettings(file), settings);
    // a file that says nothing, or one that cannot be read, leaves the defaults: the system decides
    EXPECT_FALSE(parseSettings("{}").language.hasValue());
    EXPECT_FALSE(parseSettings("not json").region.hasValue());
    EXPECT_FALSE(loadSettings(file + ".missing").language.hasValue());
}
