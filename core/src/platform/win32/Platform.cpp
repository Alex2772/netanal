#include <windows.h>
#include <tlhelp32.h>

#include <AUI/Util/kAUI.h>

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

AVector<AString> processNames() {
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return {};
    }
    AUI_DEFER { CloseHandle(snapshot); };
    AVector<AString> names;
    PROCESSENTRY32W entry { .dwSize = sizeof(PROCESSENTRY32W) };
    for (bool more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        names << AString(narrow(entry.szExeFile));
    }
    return names;
}

AString userLanguage() {
    std::wstring buffer(LOCALE_NAME_MAX_LENGTH, L'\0');
    const int length = GetUserDefaultLocaleName(buffer.data(), LOCALE_NAME_MAX_LENGTH);
    return length > 0 ? AString(narrow(std::wstring_view(buffer.data(), length - 1))) : AString("en-US");
}

}   // namespace net::platform
