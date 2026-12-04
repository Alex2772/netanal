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
    { "Yandex", "https://ya.ru" },
    { "VK", "https://vk.com" },
    { "Mail.ru", "https://mail.ru" },
    { "Public services", "https://www.gosuslugi.ru" },
    { "Sberbank", "https://www.sberbank.ru" },
    { "RBC", "https://www.rbc.ru" },
    { "Ozon", "https://www.ozon.ru" },
    { "Wildberries", "https://www.wildberries.ru" },
    { "Avito", "https://www.avito.ru" },
    { "Rambler", "https://www.rambler.ru" },
    { "Lenta", "https://lenta.ru" },
    { "2GIS", "https://2gis.ru" },
    { "Tinkoff", "https://www.tinkoff.ru" },
    { "Kinopoisk", "https://www.kinopoisk.ru" },
    { "RIA", "https://ria.ru" },
    { "Gazeta.ru", "https://www.gazeta.ru" },
    { "Kommersant", "https://www.kommersant.ru" },
    { "Vedomosti", "https://www.vedomosti.ru" },
    { "Yandex Market", "https://market.yandex.ru" },
    { "Dzen", "https://dzen.ru" },
    { "MegaFon", "https://www.megafon.ru" },
    { "MTS", "https://www.mts.ru" },
    { "Pikabu", "https://pikabu.ru" },
    { "Habr", "https://habr.com" },
    { "Russian Post", "https://www.pochta.ru" },
});

inline constexpr auto RUSSIA_FOREIGN = std::to_array<NamedSite>({
    { "Microsoft", "https://www.microsoft.com" },
    { "Apple", "https://www.apple.com" },
    { "Cloudflare", "https://www.cloudflare.com" },
    { "Wikipedia", "https://ru.wikipedia.org" },
    { "GitHub", "https://github.com" },
    { "OpenAI", "https://openai.com" },
    { "Amazon", "https://www.amazon.com" },
    { "Netflix", "https://www.netflix.com" },
    { "Reddit", "https://www.reddit.com" },
    { "Stack Overflow", "https://stackoverflow.com" },
    { "DuckDuckGo", "https://duckduckgo.com" },
    { "Dropbox", "https://www.dropbox.com" },
    { "Google", "https://www.google.com" },
    { "Bing", "https://www.bing.com" },
    { "Yahoo", "https://www.yahoo.com" },
    { "Spotify", "https://www.spotify.com" },
    { "Twitch", "https://www.twitch.tv" },
    { "Adobe", "https://www.adobe.com" },
    { "WordPress", "https://wordpress.com" },
    { "Archive.org", "https://archive.org" },
    { "BBC", "https://www.bbc.com" },
    { "CNN", "https://edition.cnn.com" },
    { "Reuters", "https://www.reuters.com" },
    { "Python", "https://www.python.org" },
    { "Mozilla", "https://www.mozilla.org" },
});

inline constexpr auto RUSSIA_BLOCKED = std::to_array<NamedSite>({
    { "Instagram", "https://www.instagram.com" },
    { "Facebook", "https://www.facebook.com" },
    { "X / Twitter", "https://x.com" },
    { "YouTube", "https://www.youtube.com" },
    { "Discord", "https://discord.com" },
    { "LinkedIn", "https://www.linkedin.com" },
    { "TikTok", "https://www.tiktok.com" },
    { "Medium", "https://medium.com" },
    { "OnlyFans", "https://onlyfans.com" },
    { "BBC", "https://www.bbc.com" },
    { "Deutsche Welle", "https://www.dw.com" },
    { "RFE/RL", "https://www.rferl.org" },
    { "Tor Project", "https://www.torproject.org" },
    { "Proton", "https://proton.me" },
    { "OpenAI", "https://openai.com" },
    { "Anthropic", "https://www.anthropic.com" },
    { "Threads", "https://www.threads.net" },
    { "Messenger", "https://www.messenger.com" },
    { "Signal", "https://signal.org" },
    { "Clubhouse", "https://www.clubhouse.com" },
    { "Meduza", "https://meduza.io" },
    { "Novaya Gazeta", "https://novayagazeta.eu" },
    { "The Insider", "https://theinsider.press" },
    { "iStories", "https://istories.media" },
    { "Bellingcat", "https://www.bellingcat.com" },
});

// ---- China: the domestic services, the foreign ones reachable from the mainland, and the blocked ones ---------------

inline constexpr auto CHINA_DOMESTIC = std::to_array<NamedSite>({
    { "Baidu", "https://www.baidu.com" },
    { "Tencent", "https://www.qq.com" },
    { "Taobao", "https://www.taobao.com" },
    { "JD.com", "https://www.jd.com" },
    { "WeChat", "https://weixin.qq.com" },
    { "Alipay", "https://www.alipay.com" },
    { "Bilibili", "https://www.bilibili.com" },
    { "Zhihu", "https://www.zhihu.com" },
    { "Douyin", "https://www.douyin.com" },
    { "Weibo", "https://weibo.com" },
    { "NetEase", "https://www.163.com" },
    { "Meituan", "https://www.meituan.com" },
    { "CSDN", "https://www.csdn.net" },
    { "Xiaohongshu", "https://www.xiaohongshu.com" },
    { "Youku", "https://www.youku.com" },
    { "iQIYI", "https://www.iqiyi.com" },
    { "Tencent Video", "https://v.qq.com" },
    { "NetEase Cloud Music", "https://music.163.com" },
    { "DingTalk", "https://www.dingtalk.com" },
    { "China Railway 12306", "https://www.12306.cn" },
    { "China Mobile", "https://www.10086.cn" },
    { "Tmall", "https://www.tmall.com" },
    { "Pinduoduo", "https://www.pinduoduo.com" },
    { "Sina", "https://www.sina.com.cn" },
    { "iCloud China", "https://www.icloud.com.cn" },
});

inline constexpr auto CHINA_FOREIGN = std::to_array<NamedSite>({
    { "Microsoft", "https://www.microsoft.com" },
    { "Apple", "https://www.apple.com" },
    { "Bing", "https://www.bing.com" },
    { "Amazon", "https://www.amazon.com" },
    { "GitHub", "https://github.com" },
    { "Yahoo", "https://www.yahoo.com" },
    { "Stack Overflow", "https://stackoverflow.com" },
    { "Python", "https://www.python.org" },
    { "Mozilla", "https://www.mozilla.org" },
    { "Adobe", "https://www.adobe.com" },
    { "IBM", "https://www.ibm.com" },
    { "Oracle", "https://www.oracle.com" },
    { "Cisco", "https://www.cisco.com" },
    { "Intel", "https://www.intel.com" },
    { "Dell", "https://www.dell.com" },
    { "HP", "https://www.hp.com" },
    { "Samsung", "https://www.samsung.com" },
    { "Sony", "https://www.sony.com" },
    { "PayPal", "https://www.paypal.com" },
    { "eBay", "https://www.ebay.com" },
    { "Booking.com", "https://www.booking.com" },
    { "Coursera", "https://www.coursera.org" },
    { "NASA", "https://www.nasa.gov" },
    { "GitLab", "https://about.gitlab.com" },
    { "Epic Games", "https://www.epicgames.com" },
});

inline constexpr auto CHINA_BLOCKED = std::to_array<NamedSite>({
    { "Google", "https://www.google.com" },
    { "YouTube", "https://www.youtube.com" },
    { "Facebook", "https://www.facebook.com" },
    { "Instagram", "https://www.instagram.com" },
    { "X / Twitter", "https://x.com" },
    { "Wikipedia", "https://www.wikipedia.org" },
    { "Discord", "https://discord.com" },
    { "Reddit", "https://www.reddit.com" },
    { "TikTok", "https://www.tiktok.com" },
    { "Netflix", "https://www.netflix.com" },
    { "Spotify", "https://www.spotify.com" },
    { "Twitch", "https://www.twitch.tv" },
    { "ChatGPT", "https://chatgpt.com" },
    { "Telegram", "https://web.telegram.org" },
    { "WhatsApp", "https://www.whatsapp.com" },
    { "Line", "https://line.me" },
    { "Signal", "https://signal.org" },
    { "Dropbox", "https://www.dropbox.com" },
    { "Archive.org", "https://archive.org" },
    { "BBC", "https://www.bbc.com" },
    { "The New York Times", "https://www.nytimes.com" },
    { "Bloomberg", "https://www.bloomberg.com" },
    { "DuckDuckGo", "https://duckduckgo.com" },
    { "Pinterest", "https://www.pinterest.com" },
    { "Docker Hub", "https://hub.docker.com" },
});

// ---- International: the world's most popular sites, news hosted abroad, and sites blocked in some countries -------

inline constexpr auto WORLD_GLOBAL = std::to_array<NamedSite>({
    { "Google", "https://www.google.com" },
    { "YouTube", "https://www.youtube.com" },
    { "Facebook", "https://www.facebook.com" },
    { "Instagram", "https://www.instagram.com" },
    { "X / Twitter", "https://x.com" },
    { "Wikipedia", "https://www.wikipedia.org" },
    { "Amazon", "https://www.amazon.com" },
    { "Netflix", "https://www.netflix.com" },
    { "Reddit", "https://www.reddit.com" },
    { "ChatGPT", "https://chatgpt.com" },
    { "GitHub", "https://github.com" },
    { "Cloudflare", "https://www.cloudflare.com" },
    { "Microsoft", "https://www.microsoft.com" },
    { "Apple", "https://www.apple.com" },
    { "TikTok", "https://www.tiktok.com" },
    { "WhatsApp", "https://www.whatsapp.com" },
    { "LinkedIn", "https://www.linkedin.com" },
    { "Twitch", "https://www.twitch.tv" },
    { "Spotify", "https://www.spotify.com" },
    { "eBay", "https://www.ebay.com" },
    { "Bing", "https://www.bing.com" },
    { "Yahoo", "https://www.yahoo.com" },
    { "Discord", "https://discord.com" },
    { "PayPal", "https://www.paypal.com" },
    { "Pinterest", "https://www.pinterest.com" },
});

inline constexpr auto WORLD_ABROAD = std::to_array<NamedSite>({
    { "BBC", "https://www.bbc.com" },
    { "CNN", "https://edition.cnn.com" },
    { "Reuters", "https://www.reuters.com" },
    { "Deutsche Welle", "https://www.dw.com" },
    { "Al Jazeera", "https://aljazeera.com" },
    { "The New York Times", "https://www.nytimes.com" },
    { "The Guardian", "https://theguardian.com" },
    { "France 24", "https://www.france24.com" },
    { "Euronews", "https://www.euronews.com" },
    { "CBC", "https://www.cbc.ca" },
    { "ABC (Australia)", "https://www.abc.net.au" },
    { "The Japan Times", "https://www.japantimes.co.jp" },
    { "Nikkei Asia", "https://asia.nikkei.com" },
    { "South China Morning Post", "https://www.scmp.com" },
    { "China Daily", "https://www.chinadaily.com.cn" },
    { "The Times of India", "https://timesofindia.indiatimes.com" },
    { "The Straits Times", "https://www.straitstimes.com" },
    { "The Hindu", "https://www.thehindu.com" },
    { "news.com.au", "https://www.news.com.au" },
    { "NZ Herald", "https://www.nzherald.co.nz" },
    { "RTE", "https://www.rte.ie" },
    { "TV 2", "https://tv2.dk" },
    { "Bangkok Post", "https://www.bangkokpost.com" },
    { "The Jakarta Post", "https://www.thejakartapost.com" },
    { "Daily Mail", "https://www.dailymail.co.uk" },
});

inline constexpr auto WORLD_BLOCKED = std::to_array<NamedSite>({
    { "Tor Project", "https://www.torproject.org" },
    { "The Pirate Bay", "https://thepiratebay.org" },
    { "1337x", "https://1337x.to" },
    { "Nyaa", "https://nyaa.si" },
    { "YTS", "https://yts.mx" },
    { "Sci-Hub", "https://sci-hub.se" },
    { "Library Genesis", "https://libgen.is" },
    { "Anna's Archive", "https://annas-archive.org" },
    { "Archive.today", "https://archive.today" },
    { "WikiLeaks", "https://wikileaks.org" },
    { "Signal", "https://signal.org" },
    { "Telegram", "https://telegram.org" },
    { "Proton", "https://proton.me" },
    { "DuckDuckGo", "https://duckduckgo.com" },
    { "MangaDex", "https://mangadex.org" },
    { "nhentai", "https://nhentai.net" },
    { "Pornhub", "https://www.pornhub.com" },
    { "XVideos", "https://www.xvideos.com" },
    { "OnlyFans", "https://onlyfans.com" },
    { "Bet365", "https://www.bet365.com" },
    { "PokerStars", "https://www.pokerstars.com" },
    { "Stake", "https://stake.com" },
    { "Binance", "https://www.binance.com" },
    { "Kraken", "https://www.kraken.com" },
    { "RuTracker", "https://rutracker.org" },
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
