#include "Streamer.h"

#include <algorithm>
#include <ranges>
#include <string_view>

#include "Platform.h"

namespace net {

namespace {

constexpr bool isDigit(char c) { return c >= '0' && c <= '9'; }

constexpr bool isHex(char c) { return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

/// An address must not be glued to a word: "v1.2.3.4" or "abc::1" are not addresses.
constexpr bool isWord(char c) { return isHex(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }

struct Found {
    /// Length of the address in the text.
    size_t length;
    /// Where its last part starts.
    size_t last;
};

constexpr bool endsHere(std::string_view rest) {
    if (rest.empty()) {
        return true;
    }
    // "1.2.3.4." at the end of a sentence is an address, "1.2.3.4.5" is not
    return !isWord(rest[0]) && !(rest.size() > 1 && rest[0] == '.' && isDigit(rest[1]));
}

/// "192.168.1.10" at the start of `s`.
constexpr AOptional<Found> ipv4At(std::string_view s) {
    size_t i = 0;
    size_t last = 0;
    for (int octet = 0; octet < 4; ++octet) {
        if (octet > 0) {
            if (i >= s.size() || s[i] != '.') {
                return std::nullopt;
            }
            ++i;
        }
        last = i;
        int value = 0;
        while (i < s.size() && isDigit(s[i]) && i - last < 3) {
            value = value * 10 + (s[i++] - '0');
        }
        if (i == last || value > 255) {
            return std::nullopt;
        }
    }
    if (!endsHere(s.substr(i))) {
        return std::nullopt;
    }
    return Found { .length = i, .last = last };
}

/// "2a00:1450::200e" or "::ffff:1.2.3.4" at the start of `s`. Requires "::" or all 8 groups, so times like
/// "12:34:56" and MAC addresses are not taken.
constexpr AOptional<Found> ipv6At(std::string_view s) {
    size_t i = 0;
    size_t last = 0;
    int colons = 0;
    bool shortened = false;
    for (;;) {
        last = i;
        while (i < s.size() && isHex(s[i]) && i - last < 4) {
            ++i;
        }
        if (i < s.size() && s[i] == '.') {
            // IPv4 tail; masked by the IPv4 pass
            const auto tail = ipv4At(s.substr(last));
            if (!tail || colons == 0) {
                return std::nullopt;
            }
            i = last + tail->length;
            break;
        }
        if (i >= s.size() || s[i] != ':') {
            break;
        }
        if (i + 1 < s.size() && s[i + 1] == ':') {
            if (shortened) {
                return std::nullopt;
            }
            shortened = true;
            ++colons;
            ++i;
        }
        ++colons;
        ++i;
    }
    if (colons > 7 || !(shortened || colons == 7) || !endsHere(s.substr(i))) {
        return std::nullopt;
    }
    return Found { .length = i, .last = last };
}

/// Replaces each address `at` finds with its masked form.
template <typename At, typename Mask>
std::string replaceAddresses(std::string_view s, At at, Mask mask) {
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const bool boundary = i == 0 || !(isWord(s[i - 1]) || s[i - 1] == '.');
        if (boundary) {
            if (auto found = at(s.substr(i))) {
                out += mask(s.substr(i, found->last));
                out += s.substr(i + found->last, found->length - found->last);
                i += found->length;
                continue;
            }
        }
        out += s[i++];
    }
    return out;
}

/// "2a00:1450:" -> "xxxx:xxxx:", keeps "::".
std::string maskGroups(std::string_view head) {
    std::string out;
    bool inGroup = false;
    for (char c : head) {
        if (c == ':') {
            out += c;
            inGroup = false;
            continue;
        }
        if (!inGroup) {
            out += "xxxx";
            inGroup = true;
        }
    }
    return out;
}

/// "192.168.1." -> "xxx.xxx.xxx."
std::string maskOctets(std::string_view) { return "xxx.xxx.xxx."; }

}   // namespace

bool isStreamerProcess(AStringView processName) {
    auto name = processName.lowercase();
    if (name.endsWith(".exe")) {
        name.resize(name.size() - std::size(std::string_view(".exe")));
    }
    return std::ranges::find(STREAMER_PROCESSES, AStringView(name)) != STREAMER_PROCESSES.end();
}

bool streamerRunning() { return std::ranges::any_of(platform::processNames(), isStreamerProcess); }

AString maskIps(AStringView text) {
    // IPv6 first: the IPv4 pass then masks the IPv4 tail of "::ffff:1.2.3.4"
    const auto v6 = replaceAddresses(text, ipv6At, maskGroups);
    return replaceAddresses(v6, ipv4At, maskOctets);
}

}   // namespace net
