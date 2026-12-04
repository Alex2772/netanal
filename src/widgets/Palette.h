#pragma once

#include <AUI/Common/AColor.h>
#include <AUI/Util/UIBuildingHelpers.h>

/// Colours shared by the widgets, not part of the theme.
namespace widgets {

inline constexpr AColor OK_GREEN = 0x66bb6a_rgb;
inline constexpr AColor WARN_ORANGE = 0xffa726_rgb;
inline constexpr AColor BAD_RED = 0xef5350_rgb;
inline constexpr AColor NEUTRAL_GREY = 0x90a4ae_rgb;
inline constexpr AColor PING_CYAN = 0x00bcd4_rgb;
inline constexpr AColor IP_TEAL = 0x26a69a_rgb;

namespace ui = aui::ui_building;

}   // namespace widgets
