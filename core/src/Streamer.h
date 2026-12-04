#pragma once

#include <array>

#include <AUI/Common/AString.h>

/// Streamer mode: while streaming software runs, IP addresses on screen are masked.
namespace net {

/// Process names of streaming software, lower case, without ".exe".
inline constexpr auto STREAMER_PROCESSES = std::to_array<AStringView>({ "obs", "obs32", "obs64" });

/// Whether `processName` ("obs64.exe", "obs") is streaming software.
bool isStreamerProcess(AStringView processName);

/// Whether streaming software is running now.
bool streamerRunning();

/// Masks every IP address in `text` but its last part: "xxx.xxx.xxx.123", "xxxx:xxxx::1".
AString maskIps(AStringView text);

}   // namespace net
