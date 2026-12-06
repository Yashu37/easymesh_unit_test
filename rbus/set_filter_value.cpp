/*
 * HANDLER: set_filter_value
 * Source : rbus utils/rbuscli/rbuscli.c, lines 1877-1917 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM; the only change is the marked FIX 1 block (switch #if 1 -> #if 0 to get the original back).  Scaffolding added: the file-static runSteps
 * counter that rbuscli.c defines at line 48, and <strings.h> for strcasecmp.
 */
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <rbus.h>

static int runSteps = __LINE__;

extern "C" {

void set_filter_value(const char* arg, rbusValue_t value)
{
    int len;
    int ival;
    float fval;
    char sval[10];
    int ret;

    runSteps = __LINE__;
    /* FIX 1 start: a NULL arg is not handed to sscanf / rbusValue_SetString */
#if 1
    if(arg == NULL)
        return;
#endif
    /* FIX 1 end */
    /*try to guess the type represented by arg*/
    ret = sscanf(arg, "%d %n", &ival, &len);
    if(ret==1 && !arg[len])
    {
        rbusValue_SetInt32(value, ival);
        return;
    }

    ret = sscanf(arg, "%f %n", &fval, &len);
    if(ret==1 && !arg[len])
    {
        rbusValue_SetSingle(value, fval);
        return;
    }

    ret = sscanf(arg, "%6s %n", sval, &len);
    if(ret==1)
    {
        if(strcasecmp(sval, "true") == 0)
        {
            rbusValue_SetBoolean(value, true);
            return;
        }
        else if(strcasecmp(sval, "false") == 0)
        {
            rbusValue_SetBoolean(value, false);
            return;
        }
    }
    /*everything else is treated as string*/
    rbusValue_SetString(value, arg);
}

} /* extern "C" */
