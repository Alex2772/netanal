#include "Settings.h"

#include <AUI/Common/AByteBuffer.h>
#include <AUI/IO/AFileInputStream.h>
#include <AUI/IO/AFileOutputStream.h>
#include <AUI/Json/AJson.h>
#include <AUI/Platform/AProcess.h>

#include "I18n.h"
#include "Region.h"

namespace net {

namespace {

/// The string value of `key`; empty if there is none or if it is null.
AOptional<AString> optionalString(const AJson& object, AStringView key) {
    if (!object.isObject()) {
        return std::nullopt;
    }
    auto item = object.asObject().contains(AString(key));
    if (!item || !item->second.isString()) {
        return std::nullopt;
    }
    return item->second.asString();
}

}   // namespace

void Settings::apply() const {
    i18n::setLanguage(language.valueOr(i18n::systemLanguage()));
    if (region) {
        if (auto chosen = region::fromId(*region)) {
            region::set(*chosen);
        }
    }
}

APath settingsFile() { return AProcess::self()->getPathToExecutable().parent() / "settings.json"; }

Settings parseSettings(AStringView json) {
    Settings settings;
    AJson root;
    try {
        root = AJson::fromString(AString(json));
    } catch (...) {
        return settings;
    }
    settings.language = optionalString(root, "language");
    settings.region = optionalString(root, "region");
    return settings;
}

Settings loadSettings(const APath& file) {
    try {
        return parseSettings(AString::fromUtf8(AByteBuffer::fromStream(AFileInputStream(file))));
    } catch (...) {
        return {};
    }
}

bool saveSettings(const Settings& settings, const APath& file) {
    AJson::Object root;
    if (settings.language) {
        root["language"] = AJson(*settings.language);
    }
    if (settings.region) {
        root["region"] = AJson(*settings.region);
    }
    try {
        AFileOutputStream(file) << AJson::toString(AJson(std::move(root)));
        return true;
    } catch (...) {
        return false;
    }
}

}   // namespace net
