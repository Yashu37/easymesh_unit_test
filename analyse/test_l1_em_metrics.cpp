/*
 * Regression tests for PR #819 (RDKBDEV-3537): exact-length validation in
 * em_metrics_t::handle_unassoc_sta_link_metrics_tlv().
 *
 * Built with the stand-in headers in gtest_shim/ (see the gtest_em_metrics
 * Makefile target). The handler is public in the harness' em_metrics_t, so it
 * is called directly: that lets the tests assert the handler's return status
 * (-1 for a malformed TLV, 0 for a valid one) and that stored metrics are
 * untouched on rejection, which the void process_msg() path cannot show.
 *
 * Each TLV value lives in a heap buffer sized exactly to the data, so any read
 * past tlv_len is caught by ASan.
 *
 * TLV value layout:
 *   Operating Class (1) | Number of STAs k (1) | k * 12-byte STA entries
 *   STA entry: MAC (6) | Channel (1) | Time Delta (4, BE) | Uplink RCPI (1)
 * Expected value length: 2 + k * sizeof(em_unassoc_sta_metric_t)
 */
#include <gtest/gtest.h>
#include <stdio.h>
#include "em_msg.h"
#include <cstring>
#include <memory>
#include <vector>

namespace {

const unsigned char kOpClass = 0x51;

class test_unassoc_em_metrics_t : public em_metrics_t {
public:
    dm_easy_mesh_t *get_data_model() override { return &m_dm; }
    em_profile_type_t get_profile_type() override { return em_profile_type_1; }
    int send_frame(unsigned char *, unsigned int, bool = false) override { return 0; }
    em_mgr_t *get_mgr() override { return nullptr; }

    dm_easy_mesh_t m_dm;
};

class UnassocStaLinkMetricsTlvTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        /* dm_easy_mesh_t's constructor leaves the counter indeterminate */
        m_em.m_dm.m_num_unassoc_sta_metrics = 0;
        memset(m_em.m_dm.m_unassoc_sta_metrics, 0, sizeof(m_em.m_dm.m_unassoc_sta_metrics));
    }

    /* One 12-byte STA entry: MAC 00:11:22:33:44:<last>, channel 6, delta 1000, rcpi 0x96 */
    static void append_sta(std::vector<unsigned char> &v, unsigned char last_mac_byte)
    {
        const unsigned char entry[sizeof(em_unassoc_sta_metric_t)] = {
            0x00, 0x11, 0x22, 0x33, 0x44, last_mac_byte,
            0x06,
            0x00, 0x00, 0x03, 0xE8,
            0x96
        };
        v.insert(v.end(), entry, entry + sizeof(entry));
    }

    static std::vector<unsigned char> make_value(unsigned char num_sta, unsigned int actual_stas,
                                                 unsigned int extra_bytes = 0)
    {
        std::vector<unsigned char> v = { kOpClass, num_sta };
        for (unsigned int i = 0; i < actual_stas; i++) {
            append_sta(v, static_cast<unsigned char>(0x55 + i));
        }
        v.insert(v.end(), extra_bytes, 0x00);
        return v;
    }

    /* Copy into an exact-size heap buffer so ASan flags any over-read */
    int call(const std::vector<unsigned char> &v)
    {
        std::unique_ptr<unsigned char[]> buf(new unsigned char[v.empty() ? 1 : v.size()]);
        if (!v.empty()) {
            memcpy(buf.get(), v.data(), v.size());
        }
        return m_em.handle_unassoc_sta_link_metrics_tlv(buf.get(), static_cast<unsigned int>(v.size()));
    }

    unsigned int count() { return m_em.m_dm.m_num_unassoc_sta_metrics; }

    void expect_rejected(const std::vector<unsigned char> &v)
    {
        EXPECT_EQ(call(v), -1);
        EXPECT_EQ(count(), 0u) << "rejected TLV must not store any STA";
    }

    test_unassoc_em_metrics_t m_em;
};

/* ---- value shorter than the 2-byte op-class + STA-count header ---- */

TEST_F(UnassocStaLinkMetricsTlvTest, EmptyValueRejected)
{
    expect_rejected({});
}

TEST_F(UnassocStaLinkMetricsTlvTest, OneByteValueRejected)
{
    expect_rejected({ kOpClass });
}

/* ---- zero STAs ---- */

TEST_F(UnassocStaLinkMetricsTlvTest, ZeroStaExactLengthAccepted)
{
    EXPECT_EQ(call(make_value(0, 0)), 0);
    EXPECT_EQ(count(), 0u);
}

TEST_F(UnassocStaLinkMetricsTlvTest, ZeroStaOneExtraByteRejected)
{
    expect_rejected(make_value(0, 0, 1));
}

TEST_F(UnassocStaLinkMetricsTlvTest, ZeroStaElevenByteValueRejected)
{
    expect_rejected(make_value(0, 0, 9));
}

/* ---- one STA ---- */

TEST_F(UnassocStaLinkMetricsTlvTest, OneStaExactLengthAccepted)
{
    EXPECT_EQ(call(make_value(1, 1)), 0);
    ASSERT_EQ(count(), 1u);

    const em_unassoc_sta_metric_entry_t &e = m_em.m_dm.m_unassoc_sta_metrics[0];
    const unsigned char mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    EXPECT_EQ(memcmp(e.sta_mac, mac, sizeof(mac)), 0);
    EXPECT_EQ(e.op_class, kOpClass);
    EXPECT_EQ(e.channel, 0x06);
    EXPECT_EQ(e.time_delta, 1000u);
    EXPECT_EQ(e.rcpi, 0x96);
}

TEST_F(UnassocStaLinkMetricsTlvTest, OneStaOneExtraByteRejected)
{
    expect_rejected(make_value(1, 1, 1));
}

TEST_F(UnassocStaLinkMetricsTlvTest, OneStaOneMissingByteRejected)
{
    std::vector<unsigned char> v = make_value(1, 1);
    v.pop_back();
    expect_rejected(v);
}

TEST_F(UnassocStaLinkMetricsTlvTest, OneStaCountButNoEntryRejected)
{
    expect_rejected(make_value(1, 0));
}

/* ---- two STAs ---- */

TEST_F(UnassocStaLinkMetricsTlvTest, TwoStaExactLengthAccepted)
{
    EXPECT_EQ(call(make_value(2, 2)), 0);
    ASSERT_EQ(count(), 2u);
    EXPECT_EQ(m_em.m_dm.m_unassoc_sta_metrics[0].sta_mac[5], 0x55);
    EXPECT_EQ(m_em.m_dm.m_unassoc_sta_metrics[1].sta_mac[5], 0x56);
}

TEST_F(UnassocStaLinkMetricsTlvTest, TwoStaOneExtraByteRejected)
{
    expect_rejected(make_value(2, 2, 1));
}

/* One complete STA followed by an incomplete one: nothing may be stored */
TEST_F(UnassocStaLinkMetricsTlvTest, CompleteStaPlusIncompleteStaRejectedWithoutPartialUpdate)
{
    std::vector<unsigned char> v = make_value(2, 1);
    v.insert(v.end(), 6, 0xAA);  /* only 6 of the second entry's 12 bytes */
    ASSERT_EQ(v.size(), 20u);
    expect_rejected(v);
}

/* ---- STA count larger than the data ---- */

TEST_F(UnassocStaLinkMetricsTlvTest, MaxStaCountWithNoEntriesRejected)
{
    expect_rejected(make_value(255, 0));
}

/* ---- a rejected TLV must not disturb metrics stored earlier ---- */

TEST_F(UnassocStaLinkMetricsTlvTest, RejectionKeepsPreviouslyStoredMetrics)
{
    ASSERT_EQ(call(make_value(1, 1)), 0);
    ASSERT_EQ(count(), 1u);

    EXPECT_EQ(call(make_value(1, 1, 1)), -1);
    EXPECT_EQ(count(), 1u);
}

} // namespace
