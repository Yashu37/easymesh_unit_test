/*
 * HANDLER: hints
 * Source : rbus utils/rbuscli/rbuscli.c, lines 2738-2937 (develop @ 1cd3abd).
 * The function body below is copied VERBATIM; the only changes are the marked FIX 1 / FIX 2 blocks (switch #if 1 -> #if 0 to get the original back).  Scaffolding added: the file-static runSteps counter
 * (rbuscli.c line 48) and rt_malloc -> malloc.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define rt_malloc malloc
static int runSteps = __LINE__;

extern "C" {

char *hints(const char *buf, int *color, int *bold) {

    int len = 0;
    /* FIX 1 start: a NULL buf is not handed to strdup / strlen / strcpy */
#if 1
    if(buf == NULL)
        return NULL;
#endif
    /* FIX 1 end */
    char* cpy = strdup(buf);
    char* line = NULL;
    char* tok = NULL;
    char* saveptr = NULL;
    int num = 0;
    char* tokens[4];/*3 or the number of tokens we scan for below*/
    char* hint = NULL;

    len = strlen(buf);
    line = rt_malloc(len + 32);/*32 or just enough room to append a word from below*/
    strcpy(line, buf);
  
    tok = strtok_r(cpy, " ", &saveptr);
    while(tok && num < 4)
    {
        tokens[num++] = tok;
        tok = strtok_r(NULL, " ", &saveptr);
    }

    if(num == 1)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "get") == 0)
        {
            hint = " path";
        }
        else if(strcmp(tokens[0], "set") == 0)
        {
            hint = " parameter type value";
        }
        else if(strcmp(tokens[0], "setc") == 0)
        {
            hint = " component [sessionid]";
        }
        else if(strcmp(tokens[0], "add") == 0)
        {
            hint = " table";
        }
        else if(strcmp(tokens[0], "del") == 0)
        {
            hint = " row";
        }
        else if(strcmp(tokens[0], "getr") == 0)
        {
            hint = " path";
        }
        else if(strcmp(tokens[0], "getn") == 0)
        {
            hint = " path";
        }
        else if(strcmp(tokens[0], "discc") == 0)
        {
            hint = " element";
        }
        else if(strcmp(tokens[0], "disce") == 0)
        {
            hint = " component";
        }
        else if(strcmp(tokens[0], "discw") == 0)
        {
            hint = " expression";
        }
        else if(strcmp(tokens[0], "reg") == 0)
        {
            hint = " type(prop,table,event,method) name";
        }
        else if(strcmp(tokens[0], "unreg") == 0)
        {
            hint = " type(prop,table,event,method) name";
        }
        else if(strcmp(tokens[0], "sub") == 0)
        {
            hint = " event [operator value initialValue]";
        }
        else if(strcmp(tokens[0], "subint") == 0)
        {
            hint = " event interval [duration] [initialValue]";
        }
        else if(strcmp(tokens[0], "rawdatasub") == 0)
        {
            hint = " event";
        }
        else if(strcmp(tokens[0], "rawdataunsub") == 0)
        {
            hint = " event";
        }
        else if(strcmp(tokens[0], "unsub") == 0)
        {
            hint = " event [operator value]";
        }
        else if(strcmp(tokens[0], "unsubint") == 0)
        {
            hint = " event interval [duration]";
        }
        else if(strcmp(tokens[0], "asub") == 0)
        {
            hint = " event [operator value]";
        }
        else if(strcmp(tokens[0], "pub") == 0)
        {
            hint = " event [data]";
        }
        else if(strcmp(tokens[0], "rawdatapub") == 0)
        {
            hint = " event [data]";
        }
        else if(strcmp(tokens[0], "method_va") == 0)
        {
            hint = " methodname parameter type value";
        }
        else if(strcmp(tokens[0], "method_na") == 0)
        {
            hint = " methodname parameter";
        }
        else if(strcmp(tokens[0], "method_no") == 0)
        {
            hint = " methodname";
        }
        else if(strcmp(tokens[0], "log") == 0)
        {
            hint = " level(debug|info|warn|error|fatal|event)";
        }
        else if(strcmp(tokens[0], "opend") == 0)
        {
            hint = " path";
        }
        else if(strcmp(tokens[0], "closed") == 0)
        {
            hint = " path";
        }
        else if(strcmp(tokens[0], "help") == 0)
        {
            hint = " [command]";
        }
    }
    else if(num == 2)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "set") == 0)
        {
            hint = " type(string,int,uint,boolean,...) value";
        }
        else if(strcmp(tokens[0], "getn") == 0)
        {
            hint = " nextLevel(true|false)";
        }
        else if(strcmp(tokens[0], "reg") == 0)
        {
            hint = " name";
        }
        else if(strcmp(tokens[0], "method_va") == 0)
        {
            hint = " parameter type value";
        }
        else if(strcmp(tokens[0], "method_na") == 0)
        {
            hint = " parameter";
        }
    }
    else if(num == 3)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "set") == 0)
        {
            hint = " value";
        }
        else if(strcmp(tokens[0], "method_va") == 0)
        {
            hint = " type(string,int,uint,boolean,...) value";
        }
    }
    else if(num == 4)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "method_va") == 0)
        {
            hint = " value";
        }
    }
    else
    {
        runSteps = __LINE__;
        hint = NULL;
    }

    free(cpy);
    free(line);
    runSteps = __LINE__;

    if(hint)
    {
        /* FIX 2 start: a NULL color / bold is skipped instead of written through */
#if 1
        if(color)
            *color = 35;
        if(bold)
            *bold = 0;
#else
        *color = 35;
        *bold = 0;
#endif
        /* FIX 2 end */
    }

    return hint;
}

} /* extern "C" */
