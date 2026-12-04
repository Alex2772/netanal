#include <gtest/gtest.h>

#include "Streamer.h"

using namespace net;

TEST(Streamer, Process) {
    EXPECT_TRUE(isStreamerProcess("obs"));
    EXPECT_TRUE(isStreamerProcess("obs64.exe"));
    EXPECT_TRUE(isStreamerProcess("OBS.EXE"));
    EXPECT_FALSE(isStreamerProcess("obsidian"));
    EXPECT_FALSE(isStreamerProcess("obs-ffmpeg-mux.exe"));
}

TEST(Streamer, MaskIpv4) {
    EXPECT_EQ(maskIps("185.12.34.123"), "xxx.xxx.xxx.123");
    EXPECT_EQ(maskIps("1.2.3.4 · Германия"), "xxx.xxx.xxx.4 · Германия");
    EXPECT_EQ(maskIps("DNS:8.8.8.8, 1.1.1.1."), "DNS:xxx.xxx.xxx.8, xxx.xxx.xxx.1.");
    EXPECT_EQ(maskIps("192.168.1.10(Основной)"), "xxx.xxx.xxx.10(Основной)");
    EXPECT_EQ(maskIps("10.0.0.1:53"), "xxx.xxx.xxx.1:53");
}

TEST(Streamer, MaskKeepsOtherText) {
    EXPECT_EQ(maskIps("NetAnal · v1.0"), "NetAnal · v1.0");
    EXPECT_EQ(maskIps("10.0.19041.1"), "10.0.19041.1");
    EXPECT_EQ(maskIps("1.2.3.4.5"), "1.2.3.4.5");
    EXPECT_EQ(maskIps("v1.2.3.4"), "v1.2.3.4");
    EXPECT_EQ(maskIps("12:34:56"), "12:34:56");
    EXPECT_EQ(maskIps("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff");
    EXPECT_EQ(maskIps("ok 12мс"), "ok 12мс");
}

TEST(Streamer, MaskIpv6) {
    EXPECT_EQ(maskIps("2a00:1450:4010:c05::71"), "xxxx:xxxx:xxxx:xxxx::71");
    EXPECT_EQ(maskIps("fe80::1%eth0"), "xxxx::1%eth0");
    EXPECT_EQ(maskIps("[::1]:443"), "[::1]:443");
    EXPECT_EQ(maskIps("2001:db8:0:0:0:0:0:1"), "xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:1");
    EXPECT_EQ(maskIps("::ffff:1.2.3.4"), "::xxxx:xxx.xxx.xxx.4");
}
