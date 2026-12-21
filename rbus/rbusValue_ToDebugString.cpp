/*
 * HANDLER: rbusValue_ToDebugString (ORIGINAL)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_value.c:418 (renamed harness_rbusValue_ToDebugString so the librbus copy,
 * used inside the library, is not replaced). Local array: char fmt[] = "rbusValue type:%s value:%s" (27 bytes, used only as the snprintf format).
 * Scaffolding: rbusValue_ToString is the harness copy harness_rbusValue_ToString (rbusValue_ToString.cpp, the function tested before), rbusValueType_ToDebugString is the real
 * one from librbus, rt_malloc is the real one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

extern "C" char const* rbusValueType_ToDebugString(rbusValueType_t type);
#define rbusValue_ToString harness_rbusValue_ToString
#define rbusValue_ToDebugString harness_rbusValue_ToDebugString

extern "C" {
char* rbusValue_ToDebugString(rbusValue_t v, char* buf, size_t buflen)
{
    int len = buflen;
    char* p = buf;
    if(!v)
        return NULL;
    char* s = rbusValue_ToString(v, NULL, 0);
    char const* t = rbusValueType_ToDebugString(v->type);
    char fmt[] = "rbusValue type:%s value:%s";
    if(!p)
    {
        len = snprintf(NULL, 0, fmt, t, s) + 1;
        p = (char*)rt_malloc(len);
    }
    snprintf(p, len, fmt, t, s);
    free(s);
    return p;
}
}
