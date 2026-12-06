/*
 * HANDLER: completion (+ its static helper find_completion)
 * Source : rbus utils/rbuscli/rbuscli.c, find_completion lines 2642-2661 and completion lines 2664-2738 (develop @ 1cd3abd).
 * Both function bodies below are copied VERBATIM; the only change is the marked FIX 1 block (switch #if 1 -> #if 0 to get the original back).  Scaffolding added: the file-static runSteps counter
 * (rbuscli.c line 48), rt_malloc -> malloc, and linenoiseAddCompletion(), which counts the call and hands the completion
 * line to cmp_capture() - a slot owned by the test runner (the real one copies the string into the linenoise list).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "common.h"

#define rt_malloc malloc
static int runSteps = __LINE__;

static void linenoiseAddCompletion(linenoiseCompletions *lc, const char *str)
{
    lc->len++;
    cmp_capture(str);
}

static char* find_completion(char* token, int count, ...)
{
    int i;
    size_t len = 0;
    va_list va;

    runSteps = __LINE__;
    va_start(va, count);
    len = strlen(token);
    for(i=0; i<count; ++i)
    {
        const char* command = va_arg(va, char*);
        if(len < strlen(command) && strncmp(token, command, len) == 0)
        {
            va_end(va);
            return strdup(command + len);
        }
    }
    va_end(va);
    return NULL;
}

extern "C" {

void completion(const char *buf, linenoiseCompletions *lc) {
    int len = 0;
    /* FIX 1 start: a NULL buf is not handed to strdup / strlen / strcpy */
#if 1
    if(buf == NULL)
        return;
#endif
    /* FIX 1 end */
    char* cpy = strdup(buf);
    char* line = NULL;
    char* tok = NULL;
    char* saveptr = NULL;
    int num = 0;
    char* tokens[3];/*3 or the number of tokens we scan for below*/
    char* completion = NULL;

    len = strlen(buf);
    line = rt_malloc(len + 32);/*32 or just enough room to append a word from below*/
    strcpy(line, buf);
  
    tok = strtok_r(cpy, " ", &saveptr);
    while(tok && num < 3)
    {
        tokens[num++] = tok;
        tok = strtok_r(NULL, " ", &saveptr);
    }

    if(num == 1)
    {
        runSteps = __LINE__;
        completion = find_completion(tokens[0], 14, "get", "set", "setc", "add", "del", "getr", "getn", "disca", "discc", "disce",
                "discw", "sub", "subint", "rawdatasub", "rawdataunsub", "unsub", "unsubint", "asub", "method_no", "method_na", "method_va", "reg",                 "unreg", "pub", "rawdatapub", "log", "quit", "opend", "closed", "help");
    }
    else if(num == 2)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "reg") == 0)
        {
            completion = find_completion(tokens[1], 4, "prop", "event", "table", "method");
        }
        else if(strcmp(tokens[0], "log") == 0)
        {
            completion = find_completion(tokens[1], 6, "events", "debug", "info", "warn", "error", "fatal");
        }
    }
    else if(num == 3)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "set") == 0)
        {
            completion = find_completion(tokens[2], 18, 
                    "string", "int", "uint", "boolean", "datetime", "single", "double",
                    "bytes", "char", "byte", "int8", "uint8", "int16", "uint16", "int32", 
                    "uint32", "int64", "uint64");
        }
    }
    else if(num == 4)
    {
        runSteps = __LINE__;
        if(strcmp(tokens[0], "method_va") == 0)
        {
            completion = find_completion(tokens[2], 18,
                    "string", "int", "uint", "boolean", "datetime", "single", "double",
                    "bytes", "char", "byte", "int8", "uint8", "int16", "uint16", "int32",
                    "uint32", "int64", "uint64");
        }
    }

    if(completion)
    {
        strcat(line, completion);
        linenoiseAddCompletion(lc, line);
    }

    free(cpy);
    free(line);
    free(completion);
    runSteps = __LINE__;
}

} /* extern "C" */
