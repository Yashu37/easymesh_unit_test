/*
 * HANDLER: rbusHandle_FetchTimeoutFromFile (ORIGINAL, no fix applied)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_handle.c:234 (static there, made extern "C").
 * Local array: buf[25] (first line of the file read with fgets(buf, sizeof(buf), fp), bounded). Scaffolding: none (stdio, errno, strtof, UINT32_MAX are the real ones).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include "common.h"

/* --- copied verbatim --- */
extern "C" uint32_t rbusHandle_FetchTimeoutFromFile(const char* fileName, uint32_t defaultTimeout)
{
    FILE* fp = fopen(fileName, "r");
    if(fp)
    {
        char buf[25] = {0};
        if(fgets(buf, sizeof(buf), fp))
        {
            char* endptr = NULL;
            errno = 0;
            float ftimeout = strtof(buf, &endptr);
            if(endptr != buf && errno != ERANGE && ftimeout > 0.0f && ftimeout <= (float)UINT32_MAX / 1000.0f)
            {
                fclose(fp);
                return (uint32_t)(ftimeout * 1000.0f);
            }
        }
        fclose(fp);
    }
    return defaultTimeout;
}
