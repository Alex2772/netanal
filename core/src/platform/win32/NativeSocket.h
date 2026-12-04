#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

#include <AUI/Common/AString.h>
#include <AUI/i18n/AI18n.h>

/// Winsock side of Socket.cpp.
namespace net::platform {

using NativeSocket = SOCKET;
inline constexpr NativeSocket NO_SOCKET = INVALID_SOCKET;

inline void ensureSocketsInit() {
    struct WinsockInit {
        WinsockInit() {
            WSADATA data;
            WSAStartup(MAKEWORD(2, 2), &data);
        }
        ~WinsockInit() { WSACleanup(); }
    };
    static WinsockInit init;
}

inline AString lastSocketError() {
    const int code = WSAGetLastError();
    switch (code) {
        case WSAECONNREFUSED:
            return "connection refused"_i18n;
        case WSAETIMEDOUT:
            return "timeout"_i18n;
        case WSAENETUNREACH:
            return "network unreachable"_i18n;
        case WSAEHOSTUNREACH:
            return "host unreachable"_i18n;
        case WSAECONNRESET:
            return "connection reset"_i18n;
        default:
            return i18n::text("socket error {}").format(code);
    }
}

inline void setLastSocketError(int code) { WSASetLastError(code); }

/// Winsock reports getaddrinfo errors through WSAGetLastError.
inline AString resolveError(int) { return lastSocketError(); }

inline int pollOne(pollfd& fd, int timeoutMs) { return WSAPoll(&fd, 1, timeoutMs); }

inline void closeSocket(NativeSocket s) { closesocket(s); }

inline void setNonBlocking(NativeSocket s) {
    u_long mode = 1;
    ioctlsocket(s, FIONBIO, &mode);
}

inline bool connectInProgress() { return WSAGetLastError() == WSAEWOULDBLOCK; }

}   // namespace net::platform
