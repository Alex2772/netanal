#include <algorithm>
#include <cstdlib>

#include "Platform.h"

namespace net::platform {

AStringView osName() { return "Linux"; }

AStringView osTitle() { return "Linux"; }

std::tm localTime(std::time_t time) {
    std::tm local {};
    localtime_r(&time, &local);
    return local;
}

AVector<AString> pingCommand(AStringView host, std::chrono::milliseconds timeout) {
    // -W takes whole seconds
    const auto seconds = std::max<int64_t>(1, std::chrono::duration_cast<std::chrono::seconds>(timeout).count());
    return { "ping", "-c", "1", "-W", AString::number(seconds), AString(host) };
}

AString userLanguage() {
    // the locale variables in order of precedence; "ru_RU.UTF-8" -> "ru-RU"
    for (const char* name : { "LC_ALL", "LC_MESSAGES", "LANG" }) {
        if (const char* value = std::getenv(name)) {
            const AStringView full(value);
            auto code = AString(full.substr(0, full.find_first_of(".@")));
            std::ranges::replace(code, '_', '-');
            if (code.length() >= 2 && code != "POSIX" && !code.starts_with("C")) {
                return code;
            }
        }
    }
    return "en-US";
}

}   // namespace net::platform
