#include <windows.h>

#include "Platform.h"
#include "Wide.h"

namespace net::platform {

AStringView osName() { return "Windows"; }

AStringView osTitle() { return "Windows 11"; }

std::tm localTime(std::time_t time) {
    std::tm local {};
    localtime_s(&local, &time);
    return local;
}

AVector<AString> pingCommand(AStringView host, std::chrono::milliseconds timeout) {
    return { "ping", "-n", "1", "-w", AString::number(timeout.count()), AString(host) };
}

AString userLanguage() {
    std::wstring buffer(LOCALE_NAME_MAX_LENGTH, L'\0');
    const int length = GetUserDefaultLocaleName(buffer.data(), LOCALE_NAME_MAX_LENGTH);
    return length > 0 ? AString(narrow(std::wstring_view(buffer.data(), length - 1))) : AString("en-US");
}

}   // namespace net::platform
