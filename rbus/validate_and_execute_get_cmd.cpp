/*
 * HANDLER: validate_and_execute_get_cmd
 * Source : rbus utils/rbuscli/rbuscli.c, lines 1160-1245 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM except the marked FIX 1 / FIX 2 blocks.  Only scaffolding added: the file-static runSteps counter (rbuscli.c line 48),
 * RBUS_CLI_MAX_PARAM (line 43), g_busHandle (line 59), g_isDebug + RBUSCLI_LOG (lines 51, the runner sets g_isDebug so the messages show),
 * getDataType_toString as a stub, verify_rbus_open() as a stub the runner controls, and the library calls rbus_get / rbus_getExt renamed
 * (#define) to stubs that record what they were given and return what the runner scripted (the real ones need a running rtrouted).
 * rbusProperty / rbusValue are the real ones from librbus.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define RBUS_CLI_MAX_PARAM      25

static int runSteps = __LINE__;
static rbusHandle_t g_busHandle = (rbusHandle_t)0x1;
static bool g_isDebug = true;
#define RBUSCLI_LOG(...) if (g_isDebug == true) {printf(__VA_ARGS__);}

static const char* getDataType_toString(rbusValueType_t type) { (void)type; return "int32"; }

/* ---- runner-controlled stubs ---- */
int vgc_open_ok = 1;            /* verify_rbus_open() result */
int vgc_get_calls = 0, vgc_getext_calls = 0;
int vgc_get_rc = 0, vgc_getext_rc = 0;
int vgc_getext_nvals = 0;       /* how many properties rbus_getExt returns */
int vgc_getext_cnt = 0;         /* numProps rbus_getExt received */
const char *vgc_get_name = NULL;
const char *vgc_getext_names[RBUS_CLI_MAX_PARAM + 1];   /* the name pointers it read (at most RBUS_CLI_MAX_PARAM) */

static bool verify_rbus_open() { return vgc_open_ok != 0; }

#define rbus_get harness_rbus_get
#define rbus_getExt harness_rbus_getExt
extern "C" rbusError_t harness_rbus_get(rbusHandle_t handle, char const* name, rbusValue_t* value)
{
    (void)handle;
    vgc_get_calls++;
    vgc_get_name = name;
    *value = NULL;
    if (vgc_get_rc == 0) {
        rbusValue_Init(value);
        rbusValue_SetInt32(*value, 42);
    }
    return (rbusError_t)vgc_get_rc;
}
extern "C" rbusError_t harness_rbus_getExt(rbusHandle_t handle, int paramCount, char const** pParamNames, int *numValues, rbusProperty_t* properties)
{
    int i;
    (void)handle;
    vgc_getext_calls++;
    vgc_getext_cnt = paramCount;
    /* the real callee reads paramCount names; read at most the declared array size so a bad count is blamed on the handler, not here */
    for (i = 0; i < paramCount && i < RBUS_CLI_MAX_PARAM; i++)
        vgc_getext_names[i] = pParamNames[i];
    *numValues = 0;
    *properties = NULL;
    if (vgc_getext_rc == 0 && vgc_getext_nvals > 0) {
        rbusProperty_t first = NULL, last = NULL;
        for (i = 0; i < vgc_getext_nvals; i++) {
            char nm[32];
            rbusValue_t v;
            rbusProperty_t p = NULL;
            snprintf(nm, sizeof(nm), "Dev.N%d", i + 1);
            rbusValue_Init(&v);
            rbusValue_SetInt32(v, 100 + i);
            rbusProperty_Init(&p, nm, v);
            rbusValue_Release(v);
            if (!first) first = p; else rbusProperty_SetNext(last, p);
            last = p;
            if (i > 0) rbusProperty_Release(p);   /* the list holds it */
        }
        *numValues = vgc_getext_nvals;
        *properties = first;
    }
    return (rbusError_t)vgc_getext_rc;
}

void validate_and_execute_get_cmd (int argc, char *argv[])
{
    rbusError_t rc = RBUS_ERROR_SUCCESS;
    int numOfInputParams = argc - 2;
    int i = 0;
    int index = 0;
    int numOfOutVals = 0;
    rbusProperty_t outputVals = NULL;
    const char *pInputParam[RBUS_CLI_MAX_PARAM] = {0, 0};
    bool isWildCard = false;

    if ((numOfInputParams < 1) || ((strcmp("-g", argv[1]) == 0) && (numOfInputParams > 1)))
    {
        RBUSCLI_LOG ("Invalid arguments. Please see the help\r\n");
        return;
    }

    if (!verify_rbus_open())
        return;

    runSteps = __LINE__;
    /* FIX 1 start: more names than pInputParam can hold are rejected, not written past the array */
    if (numOfInputParams > RBUS_CLI_MAX_PARAM)
    {
        printf ("Too many names: a maximum of %d is allowed\r\n", RBUS_CLI_MAX_PARAM);
        return;
    }
    /* FIX 1 end */
    for (index = 0, i = 2; index < numOfInputParams; index++, i++)
    {
        /* FIX 2 start: every name is checked, a NULL or empty one is rejected before any get API or strlen(name) - 1 is used */
        if (argv[i] == NULL || argv[i][0] == '\0')
        {
            RBUSCLI_LOG ("Invalid arguments. Please see the help\r\n");
            return;
        }
        /* FIX 2 end */
        pInputParam[index] = argv[i];
    }

    if(numOfInputParams == 1)
    {
        if(pInputParam[0][strlen(pInputParam[0])-1] == '.' || strchr(pInputParam[0], '*'))
	{
	    isWildCard = true;
	    if ((strcmp("-g", argv[1]) == 0))
	    {
		return;
	    }
	}
    }

    if ((!isWildCard) && (1 == numOfInputParams))
    {
        rbusValue_t getVal;
        rc = rbus_get(g_busHandle, pInputParam[0], &getVal);
        if(RBUS_ERROR_SUCCESS == rc)
        {
            numOfOutVals = 1;
            rbusProperty_Init(&outputVals, pInputParam[0], getVal);
            rbusValue_Release(getVal);
        }
    }
    else
    {
        rc = rbus_getExt(g_busHandle, numOfInputParams, pInputParam, &numOfOutVals, &outputVals);
    }

    if((RBUS_ERROR_SUCCESS == rc) && (outputVals != NULL))
    {
        rbusProperty_t next = outputVals;
        for (i = 0; i < numOfOutVals; i++)
        {
            rbusValue_t val = rbusProperty_GetValue(next);
            rbusValueType_t type = rbusValue_GetType(val);
            char *pStrVal = rbusValue_ToString(val,NULL,0);

            if ((strcmp("-g", argv[1]) == 0))
            {
                printf ("%s\n", pStrVal);
            }
            else
            {
                printf ("Parameter %2d:\r\n", i+1);
                printf ("              Name  : %s\r\n", rbusProperty_GetName(next));
                printf ("              Type  : %s\r\n", getDataType_toString(type));
                printf ("              Value : %s\r\n", pStrVal);
            }
            if(pStrVal)
            {
                free(pStrVal);
            }
            next = rbusProperty_GetNext(next);
        }
        /* Free the memory */
        rbusProperty_Release(outputVals);
    }
    else
    {
        RBUSCLI_LOG ("Failed to get the data. Error : %d\r\n",rc);
    }
}
