/*
 * HANDLER: rbusSubscriptions_saveCache (fixes 1-2 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from the CURRENT upstream rbus develop (rdkcentral/rbus, fetched 2026-12-21) src/rbus/rbus_subscriptions.c:672 (static there, made extern "C"), together with the static
 * helper rbusSubscriptions_openCache (:439), also verbatim.
 * Local array: filePath[256] ("<tmpDir>/rbus_subs_<componentName>", snprintf, bounded).
 * Scaffolding: RBUSLOG_* as no-ops, CACHE_FILE_PATH_FORMAT as in rbus_subscriptions.c, struct _rbusSubscriptions and rbusSubscription_t = the layouts in common.h.
 * rbusBuffer_*, rbusFilter_Encode, rtList_* are the real ones from librbus / librtMessage; the file system is real.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "common.h"
typedef struct _rbusSubscriptions *rbusSubscriptions_t;   /* common.h only has the struct: another harness file typedefs rbusSubscriptions_t differently */

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#define CACHE_FILE_PATH_FORMAT "%s/rbus_subs_%s"

/* --- copied verbatim --- */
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

extern "C" void rbusSubscriptions_saveCache(rbusSubscriptions_t subscriptions)
{
    FILE* file;
    rbusBuffer_t buff;
    rtListItem item;
    rbusSubscription_t* sub;
    char filePath[256];

    /* start fix 1 */
    if(!subscriptions) return;
    /* end fix 1 */

    snprintf(filePath, 256, CACHE_FILE_PATH_FORMAT, subscriptions->tmpDir, subscriptions->componentName);

    RBUSLOG_DEBUG("saving Cache %s", filePath);

    rtList_GetFront(subscriptions->subList, &item);

    if(!item)
    {
        RBUSLOG_DEBUG("no subs so removing file %s", filePath);

        if(remove(filePath) != 0)
            RBUSLOG_ERROR("failed to remove %s", filePath);

        return;
    }

    file = rbusSubscriptions_openCache(filePath, true);
    if(!file)
    {
        RBUSLOG_ERROR("failed to open %s", filePath);
        return;
    }

    rbusBuffer_Create(&buff);

    while(item)
    {
        rtListItem_GetData(item, (void**)&sub);
        if(!sub)
        {
            rbusBuffer_Destroy(buff);
            fclose(file);
            return;
        }
        /* start fix 2 */
        if(!sub->listener || !sub->eventName)
        {
            /* strlen(NULL): leave this subscription out of the cache and go on with the next one */
            rtListItem_GetNext(item, &item);
            continue;
        }
        /* end fix 2 */
        rbusBuffer_WriteStringTLV(buff, sub->listener, strlen(sub->listener)+1);
        rbusBuffer_WriteStringTLV(buff, sub->eventName, strlen(sub->eventName)+1);
        rbusBuffer_WriteInt32TLV(buff, sub->componentId);
        rbusBuffer_WriteInt32TLV(buff, sub->interval);
        rbusBuffer_WriteInt32TLV(buff, sub->duration);
        rbusBuffer_WriteInt32TLV(buff, sub->autoPublish);
        rbusBuffer_WriteInt32TLV(buff, sub->subscriptionId);
        rbusBuffer_WriteInt32TLV(buff, sub->rawData);
        rbusBuffer_WriteInt32TLV(buff, sub->filter ? 1 : 0);
        if(sub->filter)
          rbusFilter_Encode(sub->filter, buff);

        RBUSLOG_DEBUG("saved %s %s", sub->listener, sub->eventName);

        rtListItem_GetNext(item, &item);
    }

    fwrite(buff->data, 1, buff->posWrite, file);

    rbusBuffer_Destroy(buff);

    fclose(file);
}
