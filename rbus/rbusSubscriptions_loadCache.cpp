/*
 * HANDLER: rbusSubscriptions_loadCache (fix 1 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_subscriptions.c:482 (static there, made extern "C"), together with the static
 * helpers it calls, also verbatim: rbusSubscriptions_openCache (:439), rbusSubscriptions_getListenerPid (:398), rbusSubscriptions_isProcessRunning (:414),
 * rbusSubscriptions_isListenerRunning (:422) and subscriptionFree (:75).
 * Local arrays: filePath[256] ("<tmpDir>/rbus_subs_<componentName>", snprintf, bounded) and filename[RTMSG_HEADER_MAX_TOPIC_LENGTH = 256] ("/tmp/.rbus/<pid>_<componentId>", snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, VERIFY_NULL / CACHE_FILE_PATH_FORMAT as in rbus_subscriptions.c, struct _rbusSubscriptions and rbusSubscription_t = the layouts in common.h, and
 * renamed (#define) stand-ins: rbusSubscriptions_saveCache (counts the call), removeElementSubscription and TokenChain_destroy (never reached: a loaded subscription has no instances / tokens).
 * rbusBuffer_*, rbusFilter_*, rtList_*, rt_calloc are the real ones from librbus / librtMessage; the file system, kill() and access() are real.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <signal.h>
#include <unistd.h>
#include "common.h"
typedef struct _rbusSubscriptions *rbusSubscriptions_t;   /* common.h only has the struct: another harness file typedefs rbusSubscriptions_t differently */

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define VERIFY_NULL(T)         if(NULL == T){ return; }
#define CACHE_FILE_PATH_FORMAT "%s/rbus_subs_%s"
#define RTMSG_HEADER_MAX_TOPIC_LENGTH 256

int lc_saves = 0;
#define rbusSubscriptions_saveCache harness_saveCache
static void harness_saveCache(rbusSubscriptions_t subscriptions) { (void)subscriptions; lc_saves++; }
#define removeElementSubscription harness_removeElementSubscription
static void harness_removeElementSubscription(elementNode* node, rbusSubscription_t* sub) { (void)node; (void)sub; }
#define TokenChain_destroy(x) ((void)(x))

/* --- copied verbatim --- */
static void subscriptionFree(void* p)
{
    rbusSubscription_t* sub = (rbusSubscription_t*)p;
    rtListItem item;
    VERIFY_NULL(sub);

    rtList_GetFront(sub->instances, &item);
    while(item)
    {
        elementNode* node;
        rtListItem_GetData(item, (void**)&node);
        removeElementSubscription(node, sub);
        rtListItem_GetNext(item, &item);
    }
    if(sub->tokens)
        TokenChain_destroy(sub->tokens);
    if(sub->instances)
        rtList_Destroy(sub->instances, NULL);
    free(sub->eventName);
    free(sub->listener);
    if(sub->filter)
        rbusFilter_Release(sub->filter);
    free(sub);
}

static pid_t rbusSubscriptions_getListenerPid(char const* listener)
{
    pid_t pid;
    const char* p = listener + strlen(listener) - 1;
    while(*p != '.' && p != listener)
    {
        p--;
    }
    pid = atoi(p+1);
    if(pid == 0)
    {
        RBUSLOG_ERROR("pid not found in listener name %s", listener);
    }
    return pid;
}

static bool rbusSubscriptions_isProcessRunning(pid_t pid)
{
    /*sending 0 signal to kill is used to check if process running*/
    int rc = kill(pid, 0);
    RBUSLOG_DEBUG("kill check for pid %d returned %d", pid, rc);
    return rc == 0;
}

static bool rbusSubscriptions_isListenerRunning(char const* listener)
{
    /*this assumes rtMessage is appending the pid to the inbox name
      get pid and verify a process with that pid is actually running.
    */
    pid_t pid = rbusSubscriptions_getListenerPid(listener);
    if(pid > 0)
    {
        return rbusSubscriptions_isProcessRunning(pid);
    }
    /* if there's no pid appended to listener then rtMessage was updated to not append the pid
       which makes it impossible to know what a particular component's process actually is.
       so, we'll have to figure out another  solution if this every happens.
       assume its running by returning true*/
    return true;
}

static FILE* rbusSubscriptions_openCache(char const* path, bool writing)
{
    int flags = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    int fd = open(path, flags | (writing ? O_WRONLY | O_CREAT : O_RDONLY),
                  S_IRUSR | S_IWUSR);
    if(fd < 0)
    {
        if(writing || errno != ENOENT)
            RBUSLOG_ERROR("failed to open cache %s: %s", path, strerror(errno));
        return NULL;
    }

    struct stat status;
    if(fstat(fd, &status) < 0)
    {
        RBUSLOG_ERROR("failed to inspect cache %s: %s", path, strerror(errno));
        close(fd);
        return NULL;
    }
    if(!S_ISREG(status.st_mode) || status.st_uid != geteuid() ||
       status.st_nlink != 1 || (status.st_mode & (S_IWGRP | S_IWOTH)))
    {
        RBUSLOG_ERROR("rejected untrusted subscription cache %s", path);
        close(fd);
        return NULL;
    }
    /* Never truncate a pre-existing file before validating its ownership. */
    if(writing && ftruncate(fd, 0) < 0)
    {
        RBUSLOG_ERROR("failed to truncate cache %s: %s", path, strerror(errno));
        close(fd);
        return NULL;
    }

    FILE* file = fdopen(fd, writing ? "wb" : "rb");
    if(!file)
    {
        RBUSLOG_ERROR("failed to create cache stream %s: %s", path, strerror(errno));
        close(fd);
    }
    return file;
}

extern "C" void rbusSubscriptions_loadCache(rbusSubscriptions_t subscriptions)
{
    long size;
    uint16_t type, length;
    int32_t hasFilter;
    FILE* file = NULL;
    rbusBuffer_t buff = NULL;
    rbusSubscription_t* sub = NULL;
    char filePath[256];
    bool needSave = false;
    VERIFY_NULL(subscriptions);

    snprintf(filePath, 256, CACHE_FILE_PATH_FORMAT, subscriptions->tmpDir, subscriptions->componentName);

    RBUSLOG_DEBUG("file %s", filePath);

    file = rbusSubscriptions_openCache(filePath, false);
    if(!file)
        return;

    fseek(file, 0, SEEK_END);
    size = ftell(file);
    if(size <= 0)
    {
        RBUSLOG_DEBUG("file is empty %s", filePath);
        goto remove_bad_file;
    }

    rbusBuffer_Create(&buff);
    VERIFY_NULL(buff);
    rbusBuffer_Reserve(buff, size);

    fseek(file, 0, SEEK_SET);
    if(fread(buff->data, 1, size, file) != (size_t)size)
    {
        RBUSLOG_ERROR("failed to read entire file %s", filePath);
        goto remove_bad_file;
    }

    fclose(file);
    file = NULL;

    buff->posWrite += size;

    while(buff->posRead < buff->posWrite)
    {
        sub = (rbusSubscription_t*)rt_try_calloc(1, sizeof(struct _rbusSubscription));
        if(!sub)
        {
            RBUSLOG_ERROR("failed to malloc sub");
            goto remove_bad_file;
        }
        //read listener
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_STRING || length == 0 || length >= RBUS_MAX_NAME_LENGTH) goto remove_bad_file;
        if(buff->posRead + length > buff->posWrite) goto remove_bad_file;

        sub->listener = rt_calloc(1, length + 1);
        if(!sub->listener)
        {
            RBUSLOG_ERROR("failed to malloc %d bytes for listener", length);
            goto remove_bad_file;
        }
        memcpy(sub->listener, buff->data + buff->posRead, length);
        buff->posRead += length;
        /* start fix 1 */
        /* an empty listener string ("\0...") makes rbusSubscriptions_getListenerPid read listener[-1], one byte before the heap block: treat the cache as corrupted */
        if(sub->listener[0] == '\0') goto remove_bad_file;
        /* end fix 1 */

        //read eventName
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_STRING || length == 0 || length >= RBUS_MAX_NAME_LENGTH) goto remove_bad_file;
        if(buff->posRead + length > buff->posWrite) goto remove_bad_file;

        sub->eventName = rt_try_calloc(1, length + 1);
        if(!sub->eventName)
        {
            RBUSLOG_ERROR("failed to malloc %d bytes for eventName", length);
            goto remove_bad_file;
        }
        memcpy(sub->eventName, buff->data + buff->posRead, length);
        buff->posRead += length;

        //read componentId
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, &sub->componentId) < 0) goto remove_bad_file;

        //read interval
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, &sub->interval) < 0) goto remove_bad_file;

        //read duration
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, &sub->duration) < 0) goto remove_bad_file;

        //read autoPublish
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, (int*)&sub->autoPublish) < 0) goto remove_bad_file;

        //read subscriptionId
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, (int*)&sub->subscriptionId) < 0) goto remove_bad_file;

        //read rawData
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, (int*)&sub->rawData) < 0) goto remove_bad_file;

        //read hasFilter
        if(rbusBuffer_ReadUInt16(buff, &type) < 0) goto remove_bad_file;
        if(rbusBuffer_ReadUInt16(buff, &length) < 0) goto remove_bad_file;
        if(type != RBUS_INT32 && length != sizeof(int32_t)) goto remove_bad_file;
        if(rbusBuffer_ReadInt32(buff, &hasFilter) < 0) goto remove_bad_file;

        //read filter
        if(hasFilter)
        {
            if(rbusFilter_Decode(&sub->filter, buff) < 0) goto remove_bad_file;
        }
        else
        {
            sub->filter = NULL;
        }
        /*
            It's possible that we can load a sub from the cache for a listener whose process is no longer running.
            Example, this provider exited with active subscribers and thus still had those subs in its cache.
            Later those listener processes exit/crash.
            Then after that, this provider restarts and reads those now obsolete listeners.
         */
        if(!rbusSubscriptions_isListenerRunning(sub->listener))
        {
            RBUSLOG_INFO("process no longer running for listener %s", sub->listener);
            subscriptionFree(sub);
            needSave = true;
            continue;
        }
        else
        {
            char filename[RTMSG_HEADER_MAX_TOPIC_LENGTH];
            snprintf(filename, RTMSG_HEADER_MAX_TOPIC_LENGTH-1, "%s%d_%d", "/tmp/.rbus/",
                    rbusSubscriptions_getListenerPid(sub->listener), sub->componentId);
            if(access(filename, F_OK) != 0)
            {
                RBUSLOG_ERROR("file doesn't exist %s", filename);
                subscriptionFree(sub);
                needSave = true;
                continue;
            }
        }

        rtList_Create(&sub->instances);
        rtList_PushBack(subscriptions->subList, sub, NULL);

        RBUSLOG_INFO("loaded %s %s", sub->listener, sub->eventName);
    }

    rbusBuffer_Destroy(buff);

    if(needSave)
        rbusSubscriptions_saveCache(subscriptions);

    return;

remove_bad_file:

    RBUSLOG_WARN("removing corrupted file %s", filePath);

    if(file)
        fclose(file);

    if(buff)
        rbusBuffer_Destroy(buff);

    if(sub)
        subscriptionFree(sub);

    if(remove(filePath) != 0)
        RBUSLOG_ERROR("failed to remove %s", filePath);
}
