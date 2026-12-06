/*
 * HANDLER: rbusValue_ToString
 * Source : rbus src/rbus/rbus_value.c, lines 225-404 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM except the marked FIX 1 / FIX 2a / FIX 2b blocks (#if 1 -> #if 0 gives the original back).  Only scaffolding added: the includes of rbus_value.c, and the function is renamed harness_rbusValue_ToString (#define) so it does not clash with the
 * copy exported by librbus.  struct _rbusValue (copied verbatim from rbus_value.c) lives in common.h so the runner can build
 * values with the public API and poison the value's data tail.
 */
#define _GNU_SOURCE 1
#include <stdio.h>
#include <ctype.h>
#include <assert.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <errno.h>
#include <math.h>
#include <inttypes.h>
#include <float.h>
#include <limits.h>
#include "common.h"

#define rbusValue_ToString harness_rbusValue_ToString

extern "C" {

char* rbusValue_ToString(rbusValue_t v, char* buf, size_t buflen)
{
    char* p = NULL;
    int n;
    if(!v)
        return NULL;
    if(v->type == RBUS_NONE)
        return NULL;
    /* FIX 1 start: a NULL string / NULL bytes value (d.bytes == NULL) is not dereferenced */
#if 1
    if((v->type == RBUS_STRING || v->type == RBUS_BYTES) && v->d.bytes == NULL)
        return NULL;
#endif
    /* FIX 1 end */

    if (buf)
    {
      p = buf;
      n = (int)buflen;

        switch(v->type)
        {
        case RBUS_STRING:
            if(n > v->d.bytes->posWrite)
                n = v->d.bytes->posWrite;
            break;
        case RBUS_BYTES:
            /* FIX 2a start: the hex text needs 2 * posWrite + 1 bytes, not posWrite + 1 */
#if 1
            if(n > (2 * v->d.bytes->posWrite) + 1)
                n = (2 * v->d.bytes->posWrite) + 1;
#else
            if(n > v->d.bytes->posWrite + 1)
                n = v->d.bytes->posWrite + 1;
#endif
            /* FIX 2a end */
            break;
        default:
            break;
        }
    }
    else
    {
        switch(v->type)
        {
        case RBUS_STRING:
            n = v->d.bytes->posWrite;
            break;
        case RBUS_BYTES:
            n = (2 * v->d.bytes->posWrite) + 1;
            break;
        case RBUS_BOOLEAN:
            n = snprintf(p, 0, "%s", (int)v->d.b ? "true" : "false")+1;
            break;
        case RBUS_INT32:
            n = snprintf(p, 0, "%d", v->d.i32)+1;
            break;
        case RBUS_UINT32:
            n = snprintf(p, 0, "%u", v->d.u32)+1;
            break;
        case RBUS_CHAR:
            n = snprintf(p, 0, "%c", v->d.c)+1;
            break;
        case RBUS_BYTE:
            n = snprintf(p, 0, "%x", v->d.u)+1;
            break;
        case RBUS_INT8:
            n = snprintf(p, 0, "%d", v->d.i8)+1;
            break;
        case RBUS_UINT8:
            n = snprintf(p, 0, "%u", v->d.u8)+1;
            break;
        case RBUS_INT16:
            n = snprintf(p, 0, "%hd", v->d.i16)+1;
            break;
        case RBUS_UINT16:
            n = snprintf(p, 0, "%hu", v->d.u16)+1;
            break;
        case RBUS_INT64:
            n = snprintf(p, 0, "%" PRIi64, v->d.i64)+1;
            break;
        case RBUS_UINT64:
            n = snprintf(p, 0, "%" PRIu64, v->d.u64)+1;
            break;
        case RBUS_SINGLE:
            n = snprintf(p, 0, "%*f", FLT_DIG, v->d.f32)+1;
            break;
        case RBUS_DOUBLE:
            n = snprintf(p, 0, "%.*f", DBL_DIG, v->d.f64)+1;
            break;
        case RBUS_DATETIME:
            n = snprintf(p, 0, "0000-00-00T00:00:00+00:00") + 1;
            break;
        default:
            n = snprintf(p, 0, "FIXME TYPE %d", v->type)+1;
            break;
        }
        p = rt_calloc(n, 1);
    }
    
    switch(v->type)
    {
    case RBUS_STRING:
        rtString_Copy(p, (char const* ) v->d.bytes->data, n);
        break;
    case RBUS_BYTES:
    {
        int i = 0;
        /* FIX 2b start: write at most n bytes (n = size of p) including the NUL */
#if 1
        if(n > 0)
        {
            for (i = 0; i < v->d.bytes->posWrite && (i * 2) < (n - 1); i++)
                snprintf (&p[i * 2], n - (i * 2), "%02X", v->d.bytes->data[i]);
            p[((2 * v->d.bytes->posWrite) < (n - 1)) ? (2 * v->d.bytes->posWrite) : (n - 1)] = 0;
        }
#else
        for (i = 0; i < v->d.bytes->posWrite; i++)
            sprintf (&p[i * 2], "%02X", v->d.bytes->data[i]);
        p[2 * v->d.bytes->posWrite] = 0;
#endif
        /* FIX 2b end */
        break;
    }
    case RBUS_BOOLEAN:
        snprintf(p, n, "%s", (int)v->d.b ? "true" : "false");
        break;
    case RBUS_INT32:
        snprintf(p, n, "%d", v->d.i32);
        break;
    case RBUS_UINT32:
        snprintf(p, n, "%u", v->d.u32);
        break;
    case RBUS_CHAR:
        snprintf(p, n, "%c", v->d.c);
        break;
    case RBUS_BYTE:
        snprintf(p, n, "%x", v->d.u);
        break;
    case RBUS_INT8:
        snprintf(p, n, "%d", v->d.i8);
        break;
    case RBUS_UINT8:
        snprintf(p, n, "%u", v->d.u8);
        break;
    case RBUS_INT16:
        snprintf(p, n, "%hd", v->d.i16);
        break;
    case RBUS_UINT16:
        snprintf(p, n, "%hu", v->d.u16);
        break;
    case RBUS_INT64:
        snprintf(p, n, "%" PRIi64, v->d.i64);
        break;
    case RBUS_UINT64:
        snprintf(p, n, "%" PRIu64, v->d.u64);
        break;
    case RBUS_SINGLE:
        snprintf(p, n, "%*f", FLT_DIG, v->d.f32);
        break;
    case RBUS_DOUBLE:
        snprintf(p, n, "%.*f", DBL_DIG, v->d.f64);
        break;
    case RBUS_DATETIME:
        {
            char tmpBuff[40] = {0}; /* 27 bytes is good enough; */
            if(v->d.tv.m_tz.m_tzhour || v->d.tv.m_tz.m_tzmin) {
                if(v->d.tv.m_tz.m_isWest)
                    snprintf(tmpBuff, 40, "-%02d:%02d",v->d.tv.m_tz.m_tzhour, v->d.tv.m_tz.m_tzmin);
                else
                    snprintf(tmpBuff, 40, "+%02d:%02d",v->d.tv.m_tz.m_tzhour, v->d.tv.m_tz.m_tzmin);
            } else {
                snprintf(tmpBuff, 40, "Z");
            }
            if(0 == v->d.tv.m_time.tm_year) {
                snprintf(p, n, "%04d-%02d-%02dT%02d:%02d:%02d%s", v->d.tv.m_time.tm_year,
                                                                    v->d.tv.m_time.tm_mon,
                                                                    v->d.tv.m_time.tm_mday,
                                                                    v->d.tv.m_time.tm_hour,
                                                                    v->d.tv.m_time.tm_min,
                                                                    v->d.tv.m_time.tm_sec,
                                                                    tmpBuff);
            } else {
                /* tm_mon represents month from 0 to 11. So increment tm_mon by 1.
                   tm_year represents years since 1900. So add 1900 to tm_year.
                 */
                snprintf(p, n, "%04d-%02d-%02dT%02d:%02d:%02d%s", v->d.tv.m_time.tm_year+1900,
                                                                    v->d.tv.m_time.tm_mon+1,
                                                                    v->d.tv.m_time.tm_mday,
                                                                    v->d.tv.m_time.tm_hour,
                                                                    v->d.tv.m_time.tm_min,
                                                                    v->d.tv.m_time.tm_sec,
                                                                    tmpBuff);
            }
            break;
        }
    case RBUS_NONE:
        
    default:
        snprintf(p, n, "FIXME TYPE %d", v->type);
        break;
    }
    return p;
}

} /* extern "C" */
