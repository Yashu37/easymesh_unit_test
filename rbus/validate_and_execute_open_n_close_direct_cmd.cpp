/*
 * HANDLER: validate_and_execute_open_n_close_direct_cmd
 * Source : rbus utils/rbuscli/rbuscli.c, lines 1095-1158 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM except the marked FIX 1 block.  Only scaffolding added: the file-static runSteps counter (rbuscli.c line 48),
 * RBUS_CLI_MAX_PARAM (line 43), g_busHandle (line 59), gDirectHandlesHash (line 63), verify_rbus_open() as a stub the runner controls, and the
 * library calls rbus_openDirect / rbus_closeDirect renamed (#define) to stubs that return the result scripted by the runner (the real ones need a
 * running rtrouted).  rtHashMap is the real one from librtMessage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

extern "C" {
#include "rtHashMap.h"
}

#define RBUS_CLI_MAX_PARAM      25

static int runSteps = __LINE__;
static rbusHandle_t g_busHandle = (rbusHandle_t)0x1;
rtHashMap gDirectHandlesHash = NULL;

/* ---- runner-controlled stubs ---- */
int vdc_open_ok = 1;          /* verify_rbus_open() result */
int vdc_open_calls = 0, vdc_close_calls = 0;
int vdc_open_rc = 0, vdc_close_rc = 0;
const char *vdc_open_name = NULL;

static bool verify_rbus_open() { return vdc_open_ok != 0; }

#define rbus_openDirect harness_rbus_openDirect
#define rbus_closeDirect harness_rbus_closeDirect
extern "C" rbusError_t harness_rbus_openDirect(rbusHandle_t handle, rbusHandle_t* myDirectHandle, char const* parameterName)
{
    (void)handle;
    vdc_open_calls++;
    vdc_open_name = parameterName;
    *myDirectHandle = (rbusHandle_t)0x2;
    return (rbusError_t)vdc_open_rc;
}
extern "C" rbusError_t harness_rbus_closeDirect(rbusHandle_t handle)
{
    (void)handle;
    vdc_close_calls++;
    return (rbusError_t)vdc_close_rc;
}

void validate_and_execute_open_n_close_direct_cmd(int argc, char *argv[], bool isOpen)
{
    rbusError_t rc = RBUS_ERROR_SUCCESS;
    int numOfInputParams = argc - 2;
    const char *pInputParam[RBUS_CLI_MAX_PARAM] = {0, 0};

    if (numOfInputParams != 1)
    {
        printf ("Invalid arguments. Please see the help\r\n");
        return;
    }

    if (!verify_rbus_open())
        return;

    runSteps = __LINE__;
    pInputParam[0] = argv[2];

    /* FIX 1 start: a NULL or empty name is rejected before strlen(name) - 1 is used as an index */
    if(pInputParam[0] == NULL || pInputParam[0][0] == '\0')
    {
        printf ("Invalid arguments. Please see the help\r\n");
        return;
    }
    /* FIX 1 end */

    if(pInputParam[0][strlen(pInputParam[0])-1] == '.' || strchr(pInputParam[0], '*'))
    {
        printf ("Invalid arguments. Please see the help\r\n");
        return;
    }

    rbusHandle_t directHandle = NULL;
    if (isOpen)
    {
        if(!gDirectHandlesHash)
            rtHashMap_Create(&gDirectHandlesHash);

        rc = rbus_openDirect(g_busHandle, &directHandle, pInputParam[0]);
        if (RBUS_ERROR_SUCCESS != rc)
        {
            printf ("Failed to open direct connection to %s\r\n", pInputParam[0]);
        }
        else
        {
            rtHashMap_Set(gDirectHandlesHash, pInputParam[0], directHandle);
        }
    }
    else
    {
        if(gDirectHandlesHash)
            directHandle = rtHashMap_Get(gDirectHandlesHash, pInputParam[0]);

        if (directHandle)
        {
            rc = rbus_closeDirect(directHandle);
            if (RBUS_ERROR_SUCCESS != rc)
            {
                printf ("Failed to close direct connection to %s\r\n", pInputParam[0]);
            }
            else
            {
                rtHashMap_Remove(gDirectHandlesHash, pInputParam[0]);
            }
        }
        else
        {
            printf ("Failed to find direct connection to %s\r\n", pInputParam[0]);
        }
    }
    return;
}
