#include "Sites.h"

#include <AUI/Common/AByteBuffer.h>
#include <AUI/IO/AFileInputStream.h>
#include <AUI/IO/AFileOutputStream.h>
#include <AUI/Json/AJson.h>
#include <AUI/Platform/AProcess.h>

#include "I18n.h"
#include "Region.h"

namespace net {

namespace {

/// A site of a built-in list. `name` is English; the lists are shown in the current language.
struct NamedSite {
    AStringView name;
    AStringView url;
};

AVector<Site> translated(std::span<const NamedSite> sites) {
    AVector<Site> result;
    for (auto site : sites) {
        result << Site { .name = i18n::text(site.name), .url = AString(site.url) };
    }
    return result;
}

// ---- Russia: the lists of the original program -----------------------------------------------------------------

inline constexpr auto RUSSIA_DOMESTIC = std::to_array<NamedSite>({
    { .name = "Yandex", .url = "https://ya.ru" },
    { .name = "VK", .url = "https://vk.com" },
    { .name = "Mail.ru", .url = "https://mail.ru" },
    { .name = "Public services", .url = "https://www.gosuslugi.ru" },
    { .name = "Sberbank", .url = "https://www.sberbank.ru" },
    { .name = "RBC", .url = "https://www.rbc.ru" },
    { .name = "Ozon", .url = "https://www.ozon.ru" },
    { .name = "Wildberries", .url = "https://www.wildberries.ru" },
    { .name = "Avito", .url = "https://www.avito.ru" },
    { .name = "Rambler", .url = "https://www.rambler.ru" },
    { .name = "Lenta", .url = "https://lenta.ru" },
    { .name = "2GIS", .url = "https://2gis.ru" },
    { .name = "Tinkoff", .url = "https://www.tinkoff.ru" },
    { .name = "Kinopoisk", .url = "https://www.kinopoisk.ru" },
    { .name = "RIA", .url = "https://ria.ru" },
    { .name = "Gazeta.ru", .url = "https://www.gazeta.ru" },
    { .name = "Kommersant", .url = "https://www.kommersant.ru" },
    { .name = "Vedomosti", .url = "https://www.vedomosti.ru" },
    { .name = "Yandex Market", .url = "https://market.yandex.ru" },
    { .name = "Dzen", .url = "https://dzen.ru" },
    { .name = "MegaFon", .url = "https://www.megafon.ru" },
    { .name = "MTS", .url = "https://www.mts.ru" },
    { .name = "Pikabu", .url = "https://pikabu.ru" },
    { .name = "Habr", .url = "https://habr.com" },
    { .name = "Russian Post", .url = "https://www.pochta.ru" },
});

inline constexpr auto RUSSIA_FOREIGN = std::to_array<NamedSite>({
    { .name = "Microsoft", .url = "https://www.microsoft.com" },
    { .name = "Apple", .url = "https://www.apple.com" },
    { .name = "Cloudflare", .url = "https://www.cloudflare.com" },
    { .name = "Wikipedia", .url = "https://ru.wikipedia.org" },
    { .name = "GitHub", .url = "https://github.com" },
    { .name = "OpenAI", .url = "https://openai.com" },
    { .name = "Amazon", .url = "https://www.amazon.com" },
    { .name = "Netflix", .url = "https://www.netflix.com" },
    { .name = "Reddit", .url = "https://www.reddit.com" },
    { .name = "Stack Overflow", .url = "https://stackoverflow.com" },
    { .name = "DuckDuckGo", .url = "https://duckduckgo.com" },
    { .name = "Dropbox", .url = "https://www.dropbox.com" },
    { .name = "Google", .url = "https://www.google.com" },
    { .name = "Bing", .url = "https://www.bing.com" },
    { .name = "Yahoo", .url = "https://www.yahoo.com" },
    { .name = "Spotify", .url = "https://www.spotify.com" },
    { .name = "Twitch", .url = "https://www.twitch.tv" },
    { .name = "Adobe", .url = "https://www.adobe.com" },
    { .name = "WordPress", .url = "https://wordpress.com" },
    { .name = "Archive.org", .url = "https://archive.org" },
    { .name = "BBC", .url = "https://www.bbc.com" },
    { .name = "CNN", .url = "https://edition.cnn.com" },
    { .name = "Reuters", .url = "https://www.reuters.com" },
    { .name = "Python", .url = "https://www.python.org" },
    { .name = "Mozilla", .url = "https://www.mozilla.org" },
});

inline constexpr auto RUSSIA_BLOCKED = std::to_array<NamedSite>({
    { .name = "Instagram", .url = "https://www.instagram.com" },
    { .name = "Facebook", .url = "https://www.facebook.com" },
    { .name = "X / Twitter", .url = "https://x.com" },
    { .name = "YouTube", .url = "https://www.youtube.com" },
    { .name = "Discord", .url = "https://discord.com" },
    { .name = "LinkedIn", .url = "https://www.linkedin.com" },
    { .name = "TikTok", .url = "https://www.tiktok.com" },
    { .name = "Medium", .url = "https://medium.com" },
    { .name = "OnlyFans", .url = "https://onlyfans.com" },
    { .name = "BBC", .url = "https://www.bbc.com" },
    { .name = "Deutsche Welle", .url = "https://www.dw.com" },
    { .name = "RFE/RL", .url = "https://www.rferl.org" },
    { .name = "Tor Project", .url = "https://www.torproject.org" },
    { .name = "Proton", .url = "https://proton.me" },
    { .name = "OpenAI", .url = "https://openai.com" },
    { .name = "Anthropic", .url = "https://www.anthropic.com" },
    { .name = "Threads", .url = "https://www.threads.net" },
    { .name = "Messenger", .url = "https://www.messenger.com" },
    { .name = "Signal", .url = "https://signal.org" },
    { .name = "Clubhouse", .url = "https://www.clubhouse.com" },
    { .name = "Meduza", .url = "https://meduza.io" },
    { .name = "Novaya Gazeta", .url = "https://novayagazeta.eu" },
    { .name = "The Insider", .url = "https://theinsider.press" },
    { .name = "iStories", .url = "https://istories.media" },
    { .name = "Bellingcat", .url = "https://www.bellingcat.com" },
});

// ---- China: the domestic services, the foreign ones reachable from the mainland, and the blocked ones ---------------

inline constexpr auto CHINA_DOMESTIC = std::to_array<NamedSite>({
    { .name = "Baidu", .url = "https://www.baidu.com" },
    { .name = "Tencent", .url = "https://www.qq.com" },
    { .name = "Taobao", .url = "https://www.taobao.com" },
    { .name = "JD.com", .url = "https://www.jd.com" },
    { .name = "WeChat", .url = "https://weixin.qq.com" },
    { .name = "Alipay", .url = "https://www.alipay.com" },
    { .name = "Bilibili", .url = "https://www.bilibili.com" },
    { .name = "Zhihu", .url = "https://www.zhihu.com" },
    { .name = "Douyin", .url = "https://www.douyin.com" },
    { .name = "Weibo", .url = "https://weibo.com" },
    { .name = "NetEase", .url = "https://www.163.com" },
    { .name = "Meituan", .url = "https://www.meituan.com" },
    { .name = "CSDN", .url = "https://www.csdn.net" },
    { .name = "Xiaohongshu", .url = "https://www.xiaohongshu.com" },
    { .name = "Youku", .url = "https://www.youku.com" },
    { .name = "iQIYI", .url = "https://www.iqiyi.com" },
    { .name = "Tencent Video", .url = "https://v.qq.com" },
    { .name = "NetEase Cloud Music", .url = "https://music.163.com" },
    { .name = "DingTalk", .url = "https://www.dingtalk.com" },
    { .name = "China Railway 12306", .url = "https://www.12306.cn" },
    { .name = "China Mobile", .url = "https://www.10086.cn" },
    { .name = "Tmall", .url = "https://www.tmall.com" },
    { .name = "Pinduoduo", .url = "https://www.pinduoduo.com" },
    { .name = "Sina", .url = "https://www.sina.com.cn" },
    { .name = "iCloud China", .url = "https://www.icloud.com.cn" },
});

inline constexpr auto CHINA_FOREIGN = std::to_array<NamedSite>({
    { .name = "Microsoft", .url = "https://www.microsoft.com" },
    { .name = "Apple", .url = "https://www.apple.com" },
    { .name = "Bing", .url = "https://www.bing.com" },
    { .name = "Amazon", .url = "https://www.amazon.com" },
    { .name = "GitHub", .url = "https://github.com" },
    { .name = "Yahoo", .url = "https://www.yahoo.com" },
    { .name = "Stack Overflow", .url = "https://stackoverflow.com" },
    { .name = "Python", .url = "https://www.python.org" },
    { .name = "Mozilla", .url = "https://www.mozilla.org" },
    { .name = "Adobe", .url = "https://www.adobe.com" },
    { .name = "IBM", .url = "https://www.ibm.com" },
    { .name = "Oracle", .url = "https://www.oracle.com" },
    { .name = "Cisco", .url = "https://www.cisco.com" },
    { .name = "Intel", .url = "https://www.intel.com" },
    { .name = "Dell", .url = "https://www.dell.com" },
    { .name = "HP", .url = "https://www.hp.com" },
    { .name = "Samsung", .url = "https://www.samsung.com" },
    { .name = "Sony", .url = "https://www.sony.com" },
    { .name = "PayPal", .url = "https://www.paypal.com" },
    { .name = "eBay", .url = "https://www.ebay.com" },
    { .name = "Booking.com", .url = "https://www.booking.com" },
    { .name = "Coursera", .url = "https://www.coursera.org" },
    { .name = "NASA", .url = "https://www.nasa.gov" },
    { .name = "GitLab", .url = "https://about.gitlab.com" },
    { .name = "Epic Games", .url = "https://www.epicgames.com" },
});

inline constexpr auto CHINA_BLOCKED = std::to_array<NamedSite>({
    { .name = "Google", .url = "https://www.google.com" },
    { .name = "YouTube", .url = "https://www.youtube.com" },
    { .name = "Facebook", .url = "https://www.facebook.com" },
    { .name = "Instagram", .url = "https://www.instagram.com" },
    { .name = "X / Twitter", .url = "https://x.com" },
    { .name = "Wikipedia", .url = "https://www.wikipedia.org" },
    { .name = "Discord", .url = "https://discord.com" },
    { .name = "Reddit", .url = "https://www.reddit.com" },
    { .name = "TikTok", .url = "https://www.tiktok.com" },
    { .name = "Netflix", .url = "https://www.netflix.com" },
    { .name = "Spotify", .url = "https://www.spotify.com" },
    { .name = "Twitch", .url = "https://www.twitch.tv" },
    { .name = "ChatGPT", .url = "https://chatgpt.com" },
    { .name = "Telegram", .url = "https://web.telegram.org" },
    { .name = "WhatsApp", .url = "https://www.whatsapp.com" },
    { .name = "Line", .url = "https://line.me" },
    { .name = "Signal", .url = "https://signal.org" },
    { .name = "Dropbox", .url = "https://www.dropbox.com" },
    { .name = "Archive.org", .url = "https://archive.org" },
    { .name = "BBC", .url = "https://www.bbc.com" },
    { .name = "The New York Times", .url = "https://www.nytimes.com" },
    { .name = "Bloomberg", .url = "https://www.bloomberg.com" },
    { .name = "DuckDuckGo", .url = "https://duckduckgo.com" },
    { .name = "Pinterest", .url = "https://www.pinterest.com" },
    { .name = "Docker Hub", .url = "https://hub.docker.com" },
});

// ---- International: the world's most popular sites, news hosted abroad, and sites blocked in some countries -------

inline constexpr auto WORLD_GLOBAL = std::to_array<NamedSite>({
    { .name = "Google", .url = "https://www.google.com" },
    { .name = "YouTube", .url = "https://www.youtube.com" },
    { .name = "Facebook", .url = "https://www.facebook.com" },
    { .name = "Instagram", .url = "https://www.instagram.com" },
    { .name = "X / Twitter", .url = "https://x.com" },
    { .name = "Wikipedia", .url = "https://www.wikipedia.org" },
    { .name = "Amazon", .url = "https://www.amazon.com" },
    { .name = "Netflix", .url = "https://www.netflix.com" },
    { .name = "Reddit", .url = "https://www.reddit.com" },
    { .name = "ChatGPT", .url = "https://chatgpt.com" },
    { .name = "GitHub", .url = "https://github.com" },
    { .name = "Cloudflare", .url = "https://www.cloudflare.com" },
    { .name = "Microsoft", .url = "https://www.microsoft.com" },
    { .name = "Apple", .url = "https://www.apple.com" },
    { .name = "TikTok", .url = "https://www.tiktok.com" },
    { .name = "WhatsApp", .url = "https://www.whatsapp.com" },
    { .name = "LinkedIn", .url = "https://www.linkedin.com" },
    { .name = "Twitch", .url = "https://www.twitch.tv" },
    { .name = "Spotify", .url = "https://www.spotify.com" },
    { .name = "eBay", .url = "https://www.ebay.com" },
    { .name = "Bing", .url = "https://www.bing.com" },
    { .name = "Yahoo", .url = "https://www.yahoo.com" },
    { .name = "Discord", .url = "https://discord.com" },
    { .name = "PayPal", .url = "https://www.paypal.com" },
    { .name = "Pinterest", .url = "https://www.pinterest.com" },
});

inline constexpr auto WORLD_ABROAD = std::to_array<NamedSite>({
    { .name = "BBC", .url = "https://www.bbc.com" },
    { .name = "CNN", .url = "https://edition.cnn.com" },
    { .name = "Reuters", .url = "https://www.reuters.com" },
    { .name = "Deutsche Welle", .url = "https://www.dw.com" },
    { .name = "Al Jazeera", .url = "https://aljazeera.com" },
    { .name = "The New York Times", .url = "https://www.nytimes.com" },
    { .name = "The Guardian", .url = "https://theguardian.com" },
    { .name = "France 24", .url = "https://www.france24.com" },
    { .name = "Euronews", .url = "https://www.euronews.com" },
    { .name = "CBC", .url = "https://www.cbc.ca" },
    { .name = "ABC (Australia)", .url = "https://www.abc.net.au" },
    { .name = "The Japan Times", .url = "https://www.japantimes.co.jp" },
    { .name = "Nikkei Asia", .url = "https://asia.nikkei.com" },
    { .name = "South China Morning Post", .url = "https://www.scmp.com" },
    { .name = "China Daily", .url = "https://www.chinadaily.com.cn" },
    { .name = "The Times of India", .url = "https://timesofindia.indiatimes.com" },
    { .name = "The Straits Times", .url = "https://www.straitstimes.com" },
    { .name = "The Hindu", .url = "https://www.thehindu.com" },
    { .name = "news.com.au", .url = "https://www.news.com.au" },
    { .name = "NZ Herald", .url = "https://www.nzherald.co.nz" },
    { .name = "RTE", .url = "https://www.rte.ie" },
    { .name = "TV 2", .url = "https://tv2.dk" },
    { .name = "Bangkok Post", .url = "https://www.bangkokpost.com" },
    { .name = "The Jakarta Post", .url = "https://www.thejakartapost.com" },
    { .name = "Daily Mail", .url = "https://www.dailymail.co.uk" },
});

inline constexpr auto WORLD_BLOCKED = std::to_array<NamedSite>({
    { .name = "Tor Project", .url = "https://www.torproject.org" },
    { .name = "The Pirate Bay", .url = "https://thepiratebay.org" },
    { .name = "1337x", .url = "https://1337x.to" },
    { .name = "Nyaa", .url = "https://nyaa.si" },
    { .name = "YTS", .url = "https://yts.mx" },
    { .name = "Sci-Hub", .url = "https://sci-hub.se" },
    { .name = "Library Genesis", .url = "https://libgen.is" },
    { .name = "Anna's Archive", .url = "https://annas-archive.org" },
    { .name = "Archive.today", .url = "https://archive.today" },
    { .name = "WikiLeaks", .url = "https://wikileaks.org" },
    { .name = "Signal", .url = "https://signal.org" },
    { .name = "Telegram", .url = "https://telegram.org" },
    { .name = "Proton", .url = "https://proton.me" },
    { .name = "DuckDuckGo", .url = "https://duckduckgo.com" },
    { .name = "MangaDex", .url = "https://mangadex.org" },
    { .name = "nhentai", .url = "https://nhentai.net" },
    { .name = "Pornhub", .url = "https://www.pornhub.com" },
    { .name = "XVideos", .url = "https://www.xvideos.com" },
    { .name = "OnlyFans", .url = "https://onlyfans.com" },
    { .name = "Bet365", .url = "https://www.bet365.com" },
    { .name = "PokerStars", .url = "https://www.pokerstars.com" },
    { .name = "Stake", .url = "https://stake.com" },
    { .name = "Binance", .url = "https://www.binance.com" },
    { .name = "Kraken", .url = "https://www.kraken.com" },
    { .name = "RuTracker", .url = "https://rutracker.org" },
});

using Lists = PerZone<std::span<const NamedSite>>;

Lists builtIn(region::Region region) {
    using enum region::Region;
    switch (region) {
        case RUSSIA:
            return { std::span<const NamedSite>(RUSSIA_DOMESTIC), std::span<const NamedSite>(RUSSIA_FOREIGN),
                     std::span<const NamedSite>(RUSSIA_BLOCKED) };
        case CHINA:
            return { std::span<const NamedSite>(CHINA_DOMESTIC), std::span<const NamedSite>(CHINA_FOREIGN),
                     std::span<const NamedSite>(CHINA_BLOCKED) };
        case INTERNATIONAL:
            return { std::span<const NamedSite>(WORLD_GLOBAL), std::span<const NamedSite>(WORLD_ABROAD),
                     std::span<const NamedSite>(WORLD_BLOCKED) };
    }
    return {};
}

/// The original program's keys of sites.json, and the keys of the other regions.
inline constexpr auto LEGACY_KEYS = std::to_array<AStringView>({
    "RU",
    "\u0417\u0430\u0440\u0443\u0431\u0435\u0436\u043d\u044b\u0435",
    "\u0417\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043d\u043d\u044b\u0435",
});
inline constexpr auto KEYS = std::to_array<AStringView>({ "domestic", "foreign", "blocked" });

AVector<Site> parseZone(const AJson& items) {
    AVector<Site> result;
    if (!items.isArray()) {
        return result;
    }
    for (const auto& item : items.asArray()) {
        if (item.isString()) {
            if (auto url = AString(item.asString().trim()); !url.empty()) {
                result << Site { .name = hostOf(url), .url = std::move(url) };
            }
            continue;
        }
        if (item.isArray() && item.asArray().size() >= 2 && item.asArray()[0].isString() &&
            item.asArray()[1].isString()) {
            result << Site { .name = item.asArray()[0].asString(), .url = item.asArray()[1].asString() };
        }
    }
    return result;
}

/// Name of the domestic zone: Russia is "RU" as in the original, the others are called after their region.
AString domesticName(bool narrow) {
    switch (region::current()) {
        case region::Region::RUSSIA:
            return "RU";
        case region::Region::CHINA:
            return narrow ? "Domestic"_i18n : "Domestic sites"_i18n;
        case region::Region::INTERNATIONAL:
            return narrow ? "Global"_i18n : "Global sites"_i18n;
    }
    return {};
}

}   // namespace

AString zoneName(Zone zone) {
    switch (zone) {
        case Zone::DOMESTIC:
            return domesticName(false);
        case Zone::FOREIGN:
            return "Foreign sites"_i18n;
        case Zone::BLOCKED:
            return "Blocked sites"_i18n;
    }
    return {};
}

AString zoneShortName(Zone zone) {
    switch (zone) {
        case Zone::DOMESTIC:
            return domesticName(true);
        case Zone::FOREIGN:
            return "Foreign"_i18n;
        case Zone::BLOCKED:
            return "Blocked"_i18n;
    }
    return {};
}

AString zoneKey(Zone zone) {
    const auto index = zoneIndex(zone);
    if (region::current() == region::Region::RUSSIA) {
        return AString(LEGACY_KEYS[index]);
    }
    return AString(KEYS[index]);
}

AOptional<Zone> zoneFromKey(AStringView key) {
    for (auto zone : ZONES) {
        const auto index = zoneIndex(zone);
        if (key == KEYS[index] || key == LEGACY_KEYS[index]) {
            return zone;
        }
    }
    return std::nullopt;
}

AVector<Site> defaultSites(Zone zone) { return translated(builtIn(region::current())[zone]); }

SiteLists defaultSiteLists() {
    const auto lists = builtIn(region::current());
    SiteLists result;
    for (auto zone : ZONES) {
        result[zone] = translated(lists[zone]);
    }
    return result;
}

AString hostOf(AStringView url) {
    auto rest = url;
    if (auto scheme = rest.find("://"); scheme != AStringView::npos) {
        rest = rest.substr(scheme + 3);
    }
    rest = rest.substr(0, rest.find_first_of("/?#"));
    if (rest.empty()) {
        return AString(url);
    }
    return AString(rest);
}

APath sitesFile() {
    // sites.json of Russia is the original program's file; the other regions have their own
    const auto region = region::current();
    const auto name =
        region == region::Region::RUSSIA ? AString("sites.json") : "sites.{}.json"_format(region::id(region));
    return AProcess::self()->getPathToExecutable().parent() / name;
}

SiteLists parseSiteLists(AStringView json) {
    auto lists = defaultSiteLists();
    AJson root;
    try {
        root = AJson::fromString(AString(json));
    } catch (...) {
        return lists;
    }
    if (!root.isObject()) {
        return lists;
    }
    for (const auto& [key, items] : root.asObject()) {
        if (auto zone = zoneFromKey(key)) {
            if (auto parsed = parseZone(items); !parsed.empty()) {
                lists[*zone] = std::move(parsed);
            }
        }
    }
    return lists;
}

SiteLists loadSiteLists(const APath& file) {
    try {
        return parseSiteLists(AString::fromUtf8(AByteBuffer::fromStream(AFileInputStream(file))));
    } catch (...) {
        return defaultSiteLists();
    }
}

bool saveSiteLists(const SiteLists& lists, const APath& file) {
    AJson::Object root;
    for (auto zone : ZONES) {
        AJson::Array items;
        for (const auto& site : lists[zone]) {
            items << AJson(AJson::Array { AJson(site.name), AJson(site.url) });
        }
        root[zoneKey(zone)] = AJson(std::move(items));
    }
    try {
        AFileOutputStream(file) << AJson::toString(AJson(std::move(root)));
        return true;
    } catch (...) {
        return false;
    }
}

}   // namespace net
