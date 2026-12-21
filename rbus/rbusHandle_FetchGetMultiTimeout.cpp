/*
 * HANDLER: rbusHandle_FetchGetMultiTimeout (ORIGINAL, no fix applied)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_handle.c:274 (made extern "C").
 * Local array: fileName[BUF_LEN = 128] ("/tmp/rbus_<__progname>_timeout_get_wildcard_query", snprintf with BUF_LEN-1, then fileName[BUF_LEN-1] = 0: bounded).
 * Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL(T,R) and BUF_LEN as in rbus_handle.c, RBUS_TMP_DIRECTORY "/tmp" as in rbus_handle.h, struct _rbusHandle = the layout in common.h
 * (timeoutValues field added), and the renamed (#define) stand-in rbusHandle_FetchTimeoutFromFile (records the file name and default it gets, returns what the runner scripted).
 * __progname is the real glibc variable; the runner sets it to a poisoned string for a case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "common.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define VERIFY_NULL(T,R) if(NULL == T){ RBUSLOG_ERROR(#T" is NULL"); R; }
#define BUF_LEN 128
#define RBUS_TMP_DIRECTORY "/tmp"

std::vector<std::string> fgm_calls;
uint32_t fgm_ret = 0;
#define rbusHandle_FetchTimeoutFromFile harness_FetchTimeoutFromFile
static uint32_t harness_FetchTimeoutFromFile(const char* fileName, uint32_t defaultTimeout)
{
    fgm_calls.push_back(std::string("fetch:") + fileName + "|" + std::to_string(defaultTimeout));   /* reads the whole name */
    return fgm_ret;
}

/* --- copied verbatim --- */
extern "C" uint32_t rbusHandle_FetchGetMultiTimeout(rbusHandle_t handle)
{
    VERIFY_NULL(handle, return 0)
    char fileName[BUF_LEN] = {'\0'};
    snprintf(fileName, BUF_LEN-1, "%s/rbus_%s_timeout_get_wildcard_query", RBUS_TMP_DIRECTORY, __progname);
    fileName[BUF_LEN-1] = '\0';
    return rbusHandle_FetchTimeoutFromFile(fileName, handle->timeoutValues.getMultiTimeout);
}
