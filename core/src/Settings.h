#pragma once

#include <AUI/Common/AOptional.h>
#include <AUI/Common/AString.h>
#include <AUI/IO/APath.h>

/// settings.json next to the executable: the language and the region of the interface; both follow the system where
/// empty.
namespace net {

struct Settings {
    /// A locale ("zh-TW") or a catalog code; empty: the locale of the system.
    AOptional<AString> language;
    /// Id of a region (see region::id); empty: the region of the language.
    AOptional<AString> region;

    /// Makes the texts and the site lists follow the settings.
    void apply() const;

    bool operator==(const Settings&) const = default;
};

APath settingsFile();

/// The settings of `file`; the default ones if it cannot be read.
Settings loadSettings(const APath& file = settingsFile());

/// Returns false if the file could not be written.
bool saveSettings(const Settings& settings, const APath& file = settingsFile());

Settings parseSettings(AStringView json);

}   // namespace net
