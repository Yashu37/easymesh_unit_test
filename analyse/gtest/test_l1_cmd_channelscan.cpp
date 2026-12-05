/*
 * If not stated otherwise in this file or this component's LICENSE file the
 * following copyright and licenses apply:
 *
 * Copyright 2026 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <sanitizer/lsan_interface.h>
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include "em_ctrl.h"

/*
 * em_ctrl_t::cmd_channelscan(): incomplete Device/Radio paths and unknown Device/Radio instances are rejected with
 * a "Failure" status. The paths that stop after a table level reach get_table_instance() with a missing delimiter, which relies
 * on the get_table_instance() hardening in #871. The handler uses the controller singleton, so a data model is set up once for the
 * suite with in-memory SQLite (skipped on a machine that has the on-box database setup script, which init() would run for an empty
 * database). The device is added as an agent model with put_device() and holds radios 1..EM_MAX_BANDS.
 *
 * Every method name is placed in an exact-size heap buffer so AddressSanitizer reports any read past its terminating NUL.
 */

class cmd_channelscan_Test : public ::testing::Test {
protected:
    static bool usable_;
    static std::string dev;                       /* device instance (the data model id) */
    bus_data_prop_t *out = NULL;
    char *method = NULL;                          /* exact-size heap copy of the method name */

    void SetUp() override {
        if (!usable_) {
            GTEST_SKIP() << "the on-box EasyMesh database setup script is installed";
        }
    }
    void TearDown() override {
        free(method);
        method = NULL;
        free_out();
    }

    static void SetUpTestSuite() {
        __lsan_disable();
        /* init() of an empty local database runs this on-box recovery script when it is installed, and the script
         * seeds the real database: such a machine skips these tests */
        if (access("/usr/ccsp/EasyMesh/setup_sqlite_db_post.sh", X_OK) == 0) {
            usable_ = false;
            return;
        }
        em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
        ASSERT_EQ(ctrl->get_dm_ctrl()->init(":memory:", ctrl, db_client_type_local), 0);
        unsigned char mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0d };
        dm_device_t device;
        memcpy(device.m_device_info.intf.mac, mac, sizeof(mac));
        snprintf(device.m_device_info.id.net_id, sizeof(device.m_device_info.id.net_id), "Network1");
        device.m_device_info.profile = em_profile_type_1;
        /* key: <net_id>@<al mac>@<media> */
        ctrl->get_dm_ctrl()->put_device("Network1@02:00:00:00:00:0d@0", &device);
        dm_easy_mesh_t *dm = ctrl->get_data_model("Network1", mac);
        ASSERT_NE(dm, nullptr);
        ASSERT_GT(dm->get_id(), 0);               /* agent models get an instance id from set_id() */
        dev = std::to_string(dm->get_id());

        dm->set_num_radios(EM_MAX_BANDS);
        for (unsigned int r = 0; r < EM_MAX_BANDS; r++) {
            unsigned char ruid[6] = { 0x02, 0x00, 0x00, 0x00, 0x0d, static_cast<unsigned char>(r + 1) };
            memcpy(dm->get_radio_by_ref(r).get_radio_info()->id.ruid, ruid, sizeof(ruid));
        }
    }
    static void TearDownTestSuite() {
        __lsan_enable();
    }

    void free_out() {
        if (out) {
            free(out->value.raw_data.bytes);
            free(out);
            out = NULL;
        }
    }
    bus_error_t call(const std::string &name, bool with_out = true) {
        free_out();
        free(method);
        method = static_cast<char *>(malloc(name.size() + 1));
        memcpy(method, name.c_str(), name.size() + 1);
        return em_ctrl_t::cmd_channelscan(method, NULL, with_out ? &out : NULL, NULL);
    }
    void expect_failure_status() {
        ASSERT_NE(out, nullptr);
        ASSERT_NE(out->value.raw_data.bytes, nullptr);
        EXPECT_STREQ(static_cast<const char *>(out->value.raw_data.bytes), "Failure");
    }
    static std::string net() { return "Device.WiFi.DataElements.Network."; }
};

bool cmd_channelscan_Test::usable_ = true;
std::string cmd_channelscan_Test::dev;

/* A path with no Device component: get_table_instance() finds no delimiter after the network prefix */
TEST_F(cmd_channelscan_Test, PathWithoutDeviceIsRejected) {
    EXPECT_EQ(call(net() + "ChannelScanRequest()"), bus_error_invalid_input);
    expect_failure_status();
    EXPECT_EQ(call(net() + "ChannelScanRequest()", false), bus_error_invalid_input);
}

TEST_F(cmd_channelscan_Test, UnknownDeviceIsRejected) {
    EXPECT_EQ(call(net() + "Device.9999.Radio.1.ChannelScanRequest()"), bus_error_invalid_namespace);
    expect_failure_status();
}

/* The device exists but the path has no Radio component: invalid_input, not invalid_namespace */
TEST_F(cmd_channelscan_Test, PathWithoutRadioIsRejected) {
    EXPECT_EQ(call(net() + "Device." + dev + ".ChannelScanRequest()"), bus_error_invalid_input);
    expect_failure_status();
    EXPECT_EQ(call(net() + "Device." + dev + ".ChannelScanRequest()", false), bus_error_invalid_input);
}

TEST_F(cmd_channelscan_Test, UnknownRadioIsRejected) {
    EXPECT_EQ(call(net() + "Device." + dev + ".Radio.9999.ChannelScanRequest()"), bus_error_invalid_namespace);
    expect_failure_status();
}
