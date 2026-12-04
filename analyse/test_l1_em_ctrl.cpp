/*
 * handle_failed_conn_msg() regression tests for PR #897 (RDKBDEV-3655), to be added to upstream
 * tests/test_l1_em_ctrl.cpp. Copilot asked for: valid mandatory TLVs followed by undersized duplicate
 * BSSID / STA MAC / Status Code TLVs, parsing continuing, the published event keeping the valid values,
 * valid duplicates overwriting, all under the sanitizer.
 *
 * Built with the harness copy of em_ctrl_t::handle_failed_conn_msg() (handle_failed_conn_msg.cpp, fix 1
 * markers) - see the gtest_em_ctrl Makefile target. The harness bus stub records the published
 * FailedConnectionEvent JSON, so these tests CAN assert the published values; upstream there is no bus
 * descriptor in the unit tests, so the upstream copies only run the handler (ASan catches an over-read).
 *
 * Every message is copied into an exactly-sized heap buffer, so a read past the end is an ASan report:
 * on the original handler the *_before_eom cases abort.
 */
#include <gtest/gtest.h>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include "handle_failed_conn_msg.h"

namespace {

struct fc_tlv_t { unsigned char type; unsigned short len; std::vector<unsigned char> val; };

const fc_tlv_t kBssid  = {0xb8, 6, {2, 0, 0, 0, 0, 0xaa}};
const fc_tlv_t kSta    = {0x95, 6, {2, 0, 0, 0, 0, 0xbb}};
const fc_tlv_t kStatus = {0xc9, 2, {0x00, 0x10}};          /* status code 16 */
const fc_tlv_t kReason = {0xca, 2, {0x00, 0x07}};          /* reason code 7 */
const fc_tlv_t kEom    = {0x00, 0, {}};

/* header (raw hdr 14 + CMDU 8) + TLVs, in an exactly-sized heap buffer (an EOM TLV is part of the list) */
class fc_msg_t {
public:
    fc_msg_t(const std::vector<fc_tlv_t> &tlvs) {
        std::vector<unsigned char> v(22, 0);
        for (const auto &t : tlvs) {
            v.push_back(t.type);
            v.push_back(static_cast<unsigned char>(t.len >> 8));
            v.push_back(static_cast<unsigned char>(t.len & 0xff));
            v.insert(v.end(), t.val.begin(), t.val.end());
        }
        len = static_cast<unsigned int>(v.size());
        buf.reset(new unsigned char[len]);
        memcpy(buf.get(), v.data(), len);
    }
    /* runs the handler; returns the published JSON (whitespace stripped) */
    std::string run() {
        hfc::g_npub = 0; hfc::g_pub[0] = '\0'; hfc::g_no_desc = false; hfc::g_pub_fail = false;
        hfc::g_msg = buf.get(); hfc::g_len = len;
        hfc::invoke();
        return std::string(hfc::g_pub);
    }
    std::unique_ptr<unsigned char[]> buf;
    unsigned int len;
};

bool has(const std::string &s, const char *sub) { return s.find(sub) != std::string::npos; }
const char *kBssidAa = "\"BSSID\":\"02:00:00:00:00:aa\"";
const char *kStaBb   = "\"MACAddress\":\"02:00:00:00:00:bb\"";

} // namespace

/* baseline: valid mandatory TLVs are published */
TEST(em_ctrl_t, handle_failed_conn_msg_valid_mandatory_tlvs)
{
    fc_msg_t m({kBssid, kSta, kStatus, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, kBssidAa));
    EXPECT_TRUE(has(out, kStaBb));
    EXPECT_TRUE(has(out, "\"StatusCode\":16"));
}

/* a short duplicate BSSID TLV right in front of the EOM must not be read past the buffer; the valid BSSID is kept */
TEST(em_ctrl_t, handle_failed_conn_msg_short_duplicate_bssid_before_eom)
{
    fc_msg_t m({kBssid, kSta, kStatus, {0xb8, 2, {2, 0}}, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, kBssidAa));
}

/* zero-length duplicate BSSID TLV in front of the EOM */
TEST(em_ctrl_t, handle_failed_conn_msg_empty_duplicate_bssid_before_eom)
{
    fc_msg_t m({kBssid, kSta, kStatus, {0xb8, 0, {}}, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, kBssidAa));
}

/* a short duplicate STA MAC TLV in front of the EOM; the valid STA MAC is kept */
TEST(em_ctrl_t, handle_failed_conn_msg_short_duplicate_sta_mac_before_eom)
{
    fc_msg_t m({kBssid, kSta, kStatus, {0x95, 2, {2, 0}}, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, kStaBb));
}

/* a short duplicate Status Code TLV in front of the EOM; the valid status code is kept */
TEST(em_ctrl_t, handle_failed_conn_msg_short_duplicate_status_code_before_eom)
{
    fc_msg_t m({kBssid, kSta, kStatus, {0xc9, 1, {0x00}}, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, "\"StatusCode\":16"));
}

/* parsing continues after a short duplicate: the Reason Code TLV behind it is still read */
TEST(em_ctrl_t, handle_failed_conn_msg_parsing_continues_after_short_duplicate)
{
    fc_msg_t m({kBssid, kSta, kStatus, {0xb8, 2, {2, 0}}, {0x95, 3, {2, 0, 0}}, kReason, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, kBssidAa));
    EXPECT_TRUE(has(out, kStaBb));
    EXPECT_TRUE(has(out, "\"ReasonCode\":7"));
}

/* valid duplicates overwrite the earlier values (last one wins) */
TEST(em_ctrl_t, handle_failed_conn_msg_valid_duplicates_overwrite)
{
    fc_tlv_t bssid2  = {0xb8, 6, {2, 0, 0, 0, 0, 0xcc}};
    fc_tlv_t sta2    = {0x95, 6, {2, 0, 0, 0, 0, 0xdd}};
    fc_tlv_t status2 = {0xc9, 2, {0x00, 0x20}};
    fc_msg_t m({kBssid, kSta, kStatus, bssid2, sta2, status2, kEom});
    std::string out = m.run();
    EXPECT_EQ(hfc::g_npub, 1);
    EXPECT_TRUE(has(out, "\"BSSID\":\"02:00:00:00:00:cc\""));
    EXPECT_TRUE(has(out, "\"MACAddress\":\"02:00:00:00:00:dd\""));
    EXPECT_TRUE(has(out, "\"StatusCode\":32"));
}
