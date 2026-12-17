/*
 * HANDLER: execute_discover_component_cmd
 * Source : rbus utils/rbuscli/rbuscli.c, lines 963-1004 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM except the marked FIX 1 block.  Only scaffolding added: the file-static runSteps counter (rbuscli.c line 48),
 * RBUS_CLI_MAX_PARAM (line 43), g_busHandle (line 59), verify_rbus_open() as a stub the runner controls, and the library call
 * rbus_discoverComponentName renamed (#define) to a stub that records the element count and the element pointers it was given and
 * returns the result scripted by the runner (the real one needs a running rtrouted).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUS_CLI_MAX_PARAM      25

static int runSteps = __LINE__;
static rbusHandle_t g_busHandle = (rbusHandle_t)0x1;

/* ---- runner-controlled stubs ---- */
int  stub_open_ok = 1;                 /* verify_rbus_open() result */
int  stub_calls = 0;                   /* how many times the library call was made */
int  stub_cnt = 0;                     /* numElements it received */
const char *stub_elems[RBUS_CLI_MAX_PARAM + 1];   /* the element pointers it read (at most RBUS_CLI_MAX_PARAM) */
int  stub_rc = 0;                      /* scripted return code */
int  stub_ncomp = 0;                   /* scripted number of components returned */

static bool verify_rbus_open() { return stub_open_ok != 0; }

#define rbus_discoverComponentName harness_rbus_discoverComponentName
extern "C" rbusError_t harness_rbus_discoverComponentName(rbusHandle_t handle, int numElements, char const** elementNames,
                                                          int *numComponents, char ***componentName)
{
    int i;
    (void)handle;
    stub_calls++;
    stub_cnt = numElements;
    /* the real callee reads numElements entries; read at most the declared array size so a bad count is blamed on the handler, not here */
    for (i = 0; i < numElements && i < RBUS_CLI_MAX_PARAM; i++)
        stub_elems[i] = elementNames[i];
    *numComponents = 0;
    *componentName = NULL;
    if (stub_rc == 0 && stub_ncomp > 0) {
        char **o = (char **)malloc(sizeof(char *) * stub_ncomp);
        for (i = 0; i < stub_ncomp; i++) {
            o[i] = (char *)malloc(32);
            snprintf(o[i], 32, "Comp.%d", i + 1);
        }
        *numComponents = stub_ncomp;
        *componentName = o;
    }
    return (rbusError_t)stub_rc;
}

void execute_discover_component_cmd(int argc, char* argv[])
{
    rbusError_t rc = RBUS_ERROR_SUCCESS;
    int elementCnt = argc - 2;
    int index = 0;
    int i;
    int componentCnt = 0;
    char **pComponentNames;
    char const* pElementNames[RBUS_CLI_MAX_PARAM] = {0, 0};

    /* FIX 1 start (updated fix): more elements than pElementNames can hold are rejected, not written past the array
     * (checked before the bus is opened so the limit is reported even when the bus is unavailable) */
    if (elementCnt > RBUS_CLI_MAX_PARAM)
    {
        printf ("Too many elements: a maximum of %d is allowed\r\n", RBUS_CLI_MAX_PARAM);
        return;
    }
    /* FIX 1 end (updated fix) */

    if (!verify_rbus_open())
        return;

    for (index = 0, i = 2; index < elementCnt; index++, i++)
    {
        pElementNames[index] = argv[i];
    }

    runSteps = __LINE__;
    rc = rbus_discoverComponentName (g_busHandle, elementCnt, pElementNames, &componentCnt, &pComponentNames);
    if(RBUS_ERROR_SUCCESS == rc)
    {
        printf ("Discovered components for the given elements.\r\n");
        if(componentCnt)
        {
            for (i = 0; i < componentCnt; i++)
            {
                printf ("\tComponent %d: %s\r\n", (i + 1), pComponentNames[i]);
                free(pComponentNames[i]);
            }
            free(pComponentNames);
        }
        else
        {
            printf ("\tNone\r\n");
        }
    }
    else
    {
        printf ("Failed to discover components. Error Code = %d\r\n", rc);
    }
}
