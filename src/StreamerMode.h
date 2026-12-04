#pragma once

#include <AUI/Common/AProperty.h>

/// Streamer mode of the window: on while OBS runs.
namespace streamer {

AProperty<bool>& mode();

/// `text` as it may be shown: in streamer mode IP addresses are masked. Inside AUI_REACT it follows the mode.
AString hide(AStringView text);

}   // namespace streamer
