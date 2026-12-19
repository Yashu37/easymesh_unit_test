/*
 * HANDLER: rbus_open (fix 1 applied, start fix N / end fix N markers)
 *
 * Copied verbatim from rbus (develop @ 1cd3abd) src/rbus/rbus.c:2956. Local array: filename[RTMSG_HEADER_MAX_TOPIC_LENGTH = 256], written by snprintf with size 255 (bounded).
 * Scaffolding: RBUSLOG_* as no-ops, LockMutex / UnlockMutex / ERROR_CHECK as in rbus.c, struct _rbusHandle = the layout in common.h, and renamed (#define) stand-ins for what
 * is not rbus_open itself: rbusHandleList_GetByName / _IsFull / _IsEmpty / _Add, rbus_close (removes the handle from the list, frees componentName and the handle like the real
 * one, closes the broker connection when the list becomes empty), rbus_getConnection, rbus_openBrokerConnection, rbus_registerObj, rbusHandle_TimeoutValuesInit,
 * rbus_unregisterObj, rbus_unregisterClientDisconnectHandler, rbus_closeBrokerConnection and _rbus_open_pre_initialize (record the call, return what the runner scripted).
 * The only edit to the body: `FILE *fd` is declared at the top instead of at its first use (C++ does not allow the gotos to jump over it). rt_calloc / rt_free (rtMemory), rtVector_Create, pthread_* and fopen are the real ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "common.h"
#include "rbuscore_types.h"

#define RBUSLOG_DEBUG(...) do { } while (0)
#define RBUSLOG_INFO(...)  do { } while (0)
#define RBUSLOG_WARN(...)  do { } while (0)
#define RBUSLOG_ERROR(...) do { } while (0)
#ifndef RTMSG_HEADER_MAX_TOPIC_LENGTH
#define RTMSG_HEADER_MAX_TOPIC_LENGTH 256
#endif
#define RBUS_MAX_HANDLES 16
#define RBUS_HWDL_TYPE_REGULAR 0xD0D0
static pthread_mutex_t gMutex = PTHREAD_MUTEX_INITIALIZER;
#define LockMutex() pthread_mutex_lock(&gMutex)
#define UnlockMutex() pthread_mutex_unlock(&gMutex)
#define ERROR_CHECK(CMD) \
{ \
  int err; \
  if((err=CMD) != 0) \
  { \
    RBUSLOG_ERROR("Error %d:%s running command " #CMD, err, strerror(err)); \
  } \
}

std::vector<std::string> ropen_calls;
std::vector<rbusHandle_t> ropen_list;
void *ropen_conn = NULL;
int ropen_broker_rc = 0, ropen_reg_rc = 0, ropen_tmo_rc = 0;
static int ropen_conn_obj;
static int _callback_handler(char const* destination, char const* method, void* request, void* userData, void* response, const void* hdr) { (void)destination; (void)method; (void)request; (void)userData; (void)response; (void)hdr; return 0; }

#define _rbus_open_pre_initialize harness_pre_initialize
static void harness_pre_initialize(bool retain) { ropen_calls.push_back(std::string("pre:") + (retain ? "1" : "0")); }
#define rbusHandleList_GetByName harness_list_GetByName
static rbusHandle_t harness_list_GetByName(const char *name)
{
    for (size_t i = 0; i < ropen_list.size(); i++) if (strcmp(ropen_list[i]->componentName, name) == 0) return ropen_list[i];
    return NULL;
}
#define rbusHandleList_IsFull harness_list_IsFull
static bool harness_list_IsFull(void) { return ropen_list.size() >= RBUS_MAX_HANDLES; }
#define rbusHandleList_IsEmpty harness_list_IsEmpty
static bool harness_list_IsEmpty(void) { return ropen_list.empty(); }
#define rbusHandleList_Add harness_list_Add
static void harness_list_Add(rbusHandle_t h) { ropen_calls.push_back(std::string("add:") + h->componentName); ropen_list.push_back(h); }
#define rbus_getConnection harness_getConnection
static void *harness_getConnection(void) { return ropen_conn; }
#define rbus_openBrokerConnection harness_openBrokerConnection
static rbusCoreError_t harness_openBrokerConnection(const char *name)
{
    ropen_calls.push_back(std::string("broker:") + name);
    if (ropen_broker_rc == 0) ropen_conn = &ropen_conn_obj;
    return (rbusCoreError_t)ropen_broker_rc;
}
#define rbus_closeBrokerConnection harness_closeBrokerConnection
static rbusCoreError_t harness_closeBrokerConnection(void) { ropen_calls.push_back("closebroker"); ropen_conn = NULL; return RBUSCORE_SUCCESS; }
#define rbus_registerObj harness_registerObj
static rbusCoreError_t harness_registerObj(const char *name, void *cb, void *data) { (void)cb; (void)data; ropen_calls.push_back(std::string("register:") + name); return (rbusCoreError_t)ropen_reg_rc; }
#define rbus_unregisterObj harness_unregisterObj
static rbusCoreError_t harness_unregisterObj(const char *name) { ropen_calls.push_back(std::string("unregister:") + name); return RBUSCORE_SUCCESS; }
#define rbus_unregisterClientDisconnectHandler harness_unregisterDisc
static rbusCoreError_t harness_unregisterDisc(void) { ropen_calls.push_back("unregdisc"); return RBUSCORE_SUCCESS; }
#define rbusHandle_TimeoutValuesInit harness_TimeoutValuesInit
static int harness_TimeoutValuesInit(rbusHandle_t h) { (void)h; ropen_calls.push_back("timeouts"); return ropen_tmo_rc; }
#define rbus_close harness_rbus_close
static rbusError_t harness_rbus_close(rbusHandle_t handle)
{
    if (handle == NULL) { ropen_calls.push_back("close:(null)"); return RBUS_ERROR_INVALID_INPUT; }   /* real: VERIFY_HANDLE(handle) */
    ropen_calls.push_back(std::string("close:") + handle->componentName);
    for (size_t i = 0; i < ropen_list.size(); i++) if (ropen_list[i] == handle) { ropen_list.erase(ropen_list.begin() + (long)i); break; }
    free(handle->componentName);
    rt_free(handle);
    if (ropen_list.empty() && ropen_conn) { ropen_calls.push_back("closebroker"); ropen_conn = NULL; }
    return RBUS_ERROR_SUCCESS;
}

/* --- copied verbatim --- */
extern "C" rbusError_t rbus_open(rbusHandle_t* handle, char const* componentName)
{
    rbusError_t ret = RBUS_ERROR_SUCCESS;
    rbusCoreError_t err = RBUSCORE_SUCCESS;
    rbusHandle_t tmpHandle = NULL;
    static int32_t sLastComponentId = 0;
    pthread_mutexattr_t attrib;
    char filename[RTMSG_HEADER_MAX_TOPIC_LENGTH];
    FILE *fd;   /* harness: declared here (C++ forbids goto across the initialisation below) */

    if(!handle || !componentName)
    {
        if(!handle)
            RBUSLOG_WARN("%s: handle is NULL", componentName);
        if(!componentName)
            RBUSLOG_WARN("componentName is NULL");
        ret = RBUS_ERROR_INVALID_INPUT;
        goto exit_error0;
    }

    RBUSLOG_INFO("rbus open for component: %s", componentName);

    LockMutex();

    /*
        Per spec: If a component calls this API more than once, any previous busHandle
        and all previous data element registrations will be canceled.
    */
    tmpHandle = rbusHandleList_GetByName(componentName);

    if(tmpHandle)
    {
        UnlockMutex();
        RBUSLOG_WARN("(%s): closing previously opened component with the same name", componentName);
        ret = rbus_close(tmpHandle);
        /* start fix 1 */
        tmpHandle = NULL;   /* the closed handle is freed by rbus_close: the error exits below free tmpHandle again */
        /* end fix 1 */
        if(ret != RBUS_ERROR_SUCCESS)
            return ret;
        LockMutex();
    }

    _rbus_open_pre_initialize(true);

    if(rbusHandleList_IsFull())
    {
        RBUSLOG_ERROR("(%s): at maximum handle count %d", componentName, RBUS_MAX_HANDLES);
        ret = RBUS_ERROR_OUT_OF_RESOURCES;
        goto exit_error1;
    }

    /*
        Per spec: the first component that calls rbus_open will establishes a new socket connection to the bus broker.
        The connection might already be open due to a previous rbus_open or ccsp msg bus init.
    */
    if(!rbus_getConnection())
    {
        RBUSLOG_DEBUG("(%s): opening broker connection", componentName);

        if((err = rbus_openBrokerConnection(componentName)) != RBUSCORE_SUCCESS)
        {
            RBUSLOG_ERROR("(%s): rbus_openBrokerConnection error %d", componentName, err);
            goto exit_error1;
        }
    }

    tmpHandle = rt_calloc(1, sizeof(struct _rbusHandle));

    tmpHandle->m_handleType = RBUS_HWDL_TYPE_REGULAR;
    if((err = rbus_registerObj(componentName, _callback_handler, tmpHandle)) != RBUSCORE_SUCCESS)
    {
        /*This will fail if the same name was previously registered (by another rbus_open or ccsp msg bus init)*/
        RBUSLOG_ERROR("(%s): rbus_registerObj error %d", componentName, err);
        goto exit_error2;
    }
    if (rbusHandle_TimeoutValuesInit(tmpHandle) != 0)
    {
        RBUSLOG_ERROR("(%s): rbusHandle_TimeoutValuesInit failed", componentName);
        goto exit_error3;
    }
    tmpHandle->componentName = strdup(componentName);
    tmpHandle->componentId = ++sLastComponentId;
    tmpHandle->m_connection = rbus_getConnection();
    rtVector_Create(&tmpHandle->eventSubs);
    rtVector_Create(&tmpHandle->messageCallbacks);
    ERROR_CHECK(pthread_mutexattr_init(&attrib));
    ERROR_CHECK(pthread_mutexattr_settype(&attrib, PTHREAD_MUTEX_ERRORCHECK));
    ERROR_CHECK(pthread_mutex_init(&tmpHandle->handle_eventSubsMutex, &attrib));
    ERROR_CHECK(pthread_mutex_init(&tmpHandle->handle_subsMutex, &attrib));

    *handle = tmpHandle;

    rbusHandleList_Add(tmpHandle);

    UnlockMutex();

    snprintf(filename, RTMSG_HEADER_MAX_TOPIC_LENGTH-1, "%s%d_%d", "/tmp/.rbus/", getpid(), tmpHandle->componentId);
    fd  =  fopen(filename, "w");
    if (fd)
    {
        RBUSLOG_DEBUG("(%s): %s File created successfully", componentName, filename);
        fclose(fd);
    }

    RBUSLOG_INFO(" rbus open (%s) success", componentName);
    return RBUS_ERROR_SUCCESS;

exit_error3:

    if((err = rbus_unregisterObj(componentName)) != RBUSCORE_SUCCESS)
        RBUSLOG_ERROR("(%s): unregisterObj error %d", componentName, err);

exit_error2:

    if(rbus_getConnection() && rbusHandleList_IsEmpty())
        if((err = rbus_unregisterClientDisconnectHandler()) != RBUSCORE_SUCCESS)
            RBUSLOG_ERROR("(%s): unregisterClientDisconnectHandler error %d", componentName, err);

    if(rbus_getConnection() && rbusHandleList_IsEmpty())
        if((err = rbus_closeBrokerConnection()) != RBUSCORE_SUCCESS)
            RBUSLOG_ERROR("(%s): closeBrokerConnection error %d", componentName, err);

exit_error1:

    if(rbusHandleList_IsEmpty())
    {
        _rbus_open_pre_initialize(false);
    }

    UnlockMutex();

    if(tmpHandle)
        rt_free(tmpHandle);

exit_error0:

    if(ret == RBUS_ERROR_SUCCESS)
        ret = RBUS_ERROR_BUS_ERROR;

    return ret;
}
