#include "gtest/gtest.h"
#include <rbus.h>

TEST(rbusTabGetRowNamesNegTest, nullHandle)
{
    rbusRowName_t* rows = NULL;

    int rc = rbusTable_getRowNames(NULL, "Device.rbusProvider.Table.", &rows);
    EXPECT_EQ(rc, RBUS_ERROR_INVALID_INPUT);
    EXPECT_EQ(rows, nullptr);
}

TEST(rbusTabGetRowNamesNegTest, nullTableName)
{
    rbusHandle_t handle = NULL;
    rbusRowName_t* rows = NULL;

    ASSERT_EQ(rbus_open(&handle, "rbusGetRowNamesNegTest1"), RBUS_ERROR_SUCCESS);

    int rc = rbusTable_getRowNames(handle, NULL, &rows);
    EXPECT_EQ(rc, RBUS_ERROR_INVALID_INPUT);
    EXPECT_EQ(rows, nullptr);

    rbus_close(handle);
}

TEST(rbusTabGetRowNamesNegTest, nullRowNames)
{
    rbusHandle_t handle = NULL;

    ASSERT_EQ(rbus_open(&handle, "rbusGetRowNamesNegTest2"), RBUS_ERROR_SUCCESS);

    int rc = rbusTable_getRowNames(handle, "Device.rbusProvider.Table.", NULL);
    EXPECT_EQ(rc, RBUS_ERROR_INVALID_INPUT);

    rbus_close(handle);
}

