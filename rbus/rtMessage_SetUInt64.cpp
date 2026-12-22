/*
 * HANDLER: rtMessage_SetUInt64 (ORIGINAL)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rtmessage/rtMessage.c:250 (renamed su_rtMessage_SetUInt64 so it does not interpose the
 * library's own copy; the library is built with the same code). Local array: char buf[32] filled by snprintf(buf, sizeof(buf), "%" PRIu64, value) - at most 20 digits + NUL.
 * Scaffolding: struct _rtMessage is the real layout (rtMessage.c:38: cJSON* json; atomic_int count). rtMessage_Create / _GetString / _GetUInt64 / _ToString / _Release and cJSON are the
 * real library ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <atomic>
#include <cjson/cJSON.h>
#include "common.h"
#include <rtError.h>
#include <rtMessage.h>

struct _rtMessage
{
  cJSON* json;
  std::atomic<int> count;
};

extern "C" rtError su_rtMessage_SetUInt64(rtMessage message, const char* name, uint64_t value)
{
    if (!message || !name)
        return RT_ERROR_INVALID_ARG;
    char buf[32];
    snprintf(buf, sizeof(buf), "%" PRIu64, value);
    cJSON_AddItemToObject(message->json, name, cJSON_CreateString(buf));
    return RT_OK;
}
