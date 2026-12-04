#include "StreamerMode.h"

#include "Streamer.h"

namespace streamer {

AProperty<bool>& mode() {
    static AProperty<bool> mode = false;
    return mode;
}

AString hide(AStringView text) { return *mode() ? net::maskIps(text) : AString(text); }

}   // namespace streamer
