#include "widgets/Flag.h"

#include <AUI/ASS/ASS.h>
#include <AUI/Render/IRenderer.h>
#include <AUI/Util/UIBuildingHelpers.h>

#include <algorithm>

#include "Match.h"
#include "Theme.h"
#include "widgets/Basics.h"
#include "widgets/Palette.h"

using namespace ass;
using namespace declarative;
using namespace widgets;
using net::match;
using net::Severity;
using net::Verdict;

namespace {

// ---- flags -----------------------------------------------------------------------------------------------------

struct Stripes {
    AStringView code;
    AVector<AColor> colors;
};

const AVector<Stripes> H_FLAGS = {
    { .code = "RU", .colors = { 0xffffff_rgb, 0x0039a6_rgb, 0xd52b1e_rgb } },
    { .code = "PL", .colors = { 0xffffff_rgb, 0xdc143c_rgb } },
    { .code = "DE", .colors = { 0x000000_rgb, 0xdd0000_rgb, 0xffce00_rgb } },
    { .code = "NL", .colors = { 0xae1c28_rgb, 0xffffff_rgb, 0x21468b_rgb } },
    { .code = "AT", .colors = { 0xed2939_rgb, 0xffffff_rgb, 0xed2939_rgb } },
    { .code = "HU", .colors = { 0xcd2a3e_rgb, 0xffffff_rgb, 0x436f4d_rgb } },
    { .code = "BG", .colors = { 0xffffff_rgb, 0x00966e_rgb, 0xd62612_rgb } },
    { .code = "LT", .colors = { 0xfdb913_rgb, 0x006a44_rgb, 0xc1272d_rgb } },
    { .code = "EE", .colors = { 0x0072ce_rgb, 0x000000_rgb, 0xffffff_rgb } },
    { .code = "LU", .colors = { 0xed2939_rgb, 0xffffff_rgb, 0x00a1de_rgb } },
    { .code = "CO", .colors = { 0xfcd116_rgb, 0x003893_rgb, 0xce1126_rgb } },
    { .code = "AR", .colors = { 0x74acdf_rgb, 0xffffff_rgb, 0x74acdf_rgb } },
};

const AVector<Stripes> V_FLAGS = {
    { .code = "FR", .colors = { 0x0055a4_rgb, 0xffffff_rgb, 0xef4135_rgb } },
    { .code = "IT", .colors = { 0x009246_rgb, 0xffffff_rgb, 0xce2b37_rgb } },
    { .code = "IE", .colors = { 0x169b62_rgb, 0xffffff_rgb, 0xff883e_rgb } },
    { .code = "BE", .colors = { 0x000000_rgb, 0xfdda24_rgb, 0xef3340_rgb } },
    { .code = "RO", .colors = { 0x002b7f_rgb, 0xfcd116_rgb, 0xce1126_rgb } },
};

/// Background and cross colours; GB is drawn the same way.
const AVector<Stripes> CROSS_FLAGS = {
    { .code = "FI", .colors = { 0xffffff_rgb, 0x003580_rgb } }, { .code = "SE", .colors = { 0x006aa7_rgb, 0xfecc00_rgb } },
    { .code = "NO", .colors = { 0xba0c2f_rgb, 0xffffff_rgb } }, { .code = "DK", .colors = { 0xc60c30_rgb, 0xffffff_rgb } },
    { .code = "IS", .colors = { 0x02529c_rgb, 0xffffff_rgb } }, { .code = "GB", .colors = { 0x012169_rgb, 0xffffff_rgb } },
};

AOptional<Stripes> findFlag(const AVector<Stripes>& flags, AStringView code) {
    const auto it = std::ranges::find_if(flags, [&](const Stripes& s) { return s.code == code; });
    if (it == flags.end()) {
        return std::nullopt;
    }
    return *it;
}

struct CountryName {
    AStringView name;
    AStringView code;
};

constexpr auto COUNTRY_CODES = std::to_array<CountryName>({
    { .name = "Russia", .code = "RU" },         { .name = "Russian Federation", .code = "RU" },
    { .name = "Germany", .code = "DE" },        { .name = "Poland", .code = "PL" },
    { .name = "United States", .code = "US" },  { .name = "Netherlands", .code = "NL" },
    { .name = "Luxembourg", .code = "LU" },     { .name = "Finland", .code = "FI" },
    { .name = "Sweden", .code = "SE" },         { .name = "France", .code = "FR" },
    { .name = "United Kingdom", .code = "GB" }, { .name = "Australia", .code = "AU" },
    { .name = "Canada", .code = "CA" },         { .name = "Switzerland", .code = "CH" },
    { .name = "Austria", .code = "AT" },        { .name = "Czechia", .code = "CZ" },
    { .name = "Estonia", .code = "EE" },        { .name = "Latvia", .code = "LV" },
    { .name = "Lithuania", .code = "LT" },      { .name = "Turkey", .code = "TR" },
    { .name = "Kazakhstan", .code = "KZ" },     { .name = "Singapore", .code = "SG" },
    { .name = "Japan", .code = "JP" },          { .name = "South Korea", .code = "KR" },
    { .name = "China", .code = "CN" },          { .name = "India", .code = "IN" },
    { .name = "Brazil", .code = "BR" },         { .name = "Ukraine", .code = "UA" },
    { .name = "Belarus", .code = "BY" },
});

class FlagView : public AViewContainer {
public:
    FlagView() {
        setLayout(std::make_unique<AStackedLayout>());
        mBadge = text("", { ".w700" }) AUI_OVERRIDE_STYLE { FontSize { 8_dp }, TextColor { 0xe0e0e0_rgb } };
        addView(mBadge);
        setCustomStyle({ FixedSize { 20_dp, 14_dp }, BackgroundSolid { 0x37474f_rgb }, AOverflow::HIDDEN });
        setVisibility(Visibility::GONE);
    }

    void setCountry(const AString& value) {
        mCode = countryCode(value);
        if (mCode.empty()) {
            setVisibility(Visibility::GONE);
            return;
        }
        const bool drawn = findFlag(H_FLAGS, mCode) || findFlag(V_FLAGS, mCode) || findFlag(CROSS_FLAGS, mCode) ||
                           mCode == "US";
        mBadge->setText(drawn ? AString() : AString(mCode.substr(0, 2)));
        setVisibility(Visibility::VISIBLE);
        redraw();
    }

    void render(ARenderContext ctx) override {
        AViewContainer::render(ctx);
        const auto w = float(getWidth());
        const auto h = float(getHeight());
        auto fill = [&](AColor color, glm::vec2 pos, glm::vec2 size) {
            ctx.render.rectangle(ASolidBrush { color }, pos, size);
        };
        if (auto f = findFlag(H_FLAGS, mCode)) {
            const auto n = float(f->colors.size());
            for (size_t i = 0; i < f->colors.size(); ++i) {
                fill(f->colors[i], { 0, std::floor(i * h / n) }, { w, std::floor(h / n) + 1 });
            }
            return;
        }
        if (auto f = findFlag(V_FLAGS, mCode)) {
            const auto n = float(f->colors.size());
            for (size_t i = 0; i < f->colors.size(); ++i) {
                fill(f->colors[i], { std::floor(i * w / n), 0 }, { std::floor(w / n) + 1, h });
            }
            return;
        }
        if (auto f = findFlag(CROSS_FLAGS, mCode)) {
            fill(f->colors[0], { 0, 0 }, { w, h });
            fill(f->colors[1], { 0, std::floor(h * 2 / 5) }, { w, std::max(2.f, std::floor(h / 5)) });
            fill(f->colors[1], { std::floor(w * 2 / 5), 0 }, { std::max(2.f, std::floor(w / 5)), h });
            return;
        }
        if (mCode != "US") {
            return;
        }
        for (int i = 0; i < 7; ++i) {
            fill(i % 2 == 0 ? 0xb22234_rgb : 0xffffff_rgb, { 0, std::floor(i * h / 7) }, { w, std::floor(h / 7) + 1 });
        }
        fill(0x3c3b6e_rgb, { 0, 0 }, { std::floor(w * 0.45f), std::floor(h * 0.55f) });
    }

private:
    AString mCode;
    _<ALabel> mBadge;
};

}   // namespace

AString countryCode(AStringView value) {
    const auto v = AString(value).trim();
    if (v.length() == 2 && std::ranges::all_of(v, [](auto c) { return std::isalpha(int(c)); })) {
        return v.uppercase();
    }
    for (const auto& c : COUNTRY_CODES) {
        if (c.name == v) {
            return AString(c.code);
        }
    }
    return {};
}

_<AView> Flag::operator()() {
    return ui::view<FlagView> {} AUI_LET { bindSetter(country, it, &FlagView::setCountry); };
}
