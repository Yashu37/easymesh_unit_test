/* rbusOpenDirect_SubAdd harness types. Own header, kept out of common.h so the other rbus harness objects are not rebuilt. */
#ifndef RBUSOPENDIRECT_SUBADD_H
#define RBUSOPENDIRECT_SUBADD_H
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>
#include <rbus.h>
extern "C" {
#include <rtVector.h>
}

#define ROD_GUARD 128
/* rbusEventSubscriptionInternal_t, copied from src/rbus/rbus.c:114 */
typedef struct _rbusEventSubscriptionInternal
{
    bool                        dirty;
    bool                        rawData;
    rbusEventSubscription_t*    sub;
    uint32_t                    subscriptionId;
} rbusEventSubscriptionInternal_t;
/* the real rbusMessage_HasListener / RemoveListener / AddPrivateListener read the handle (messageCallbacks / m_connection): the stand-in handle models that */
struct rod_handle { void *messageCallbacks; };

typedef struct { int kind; int raw; unsigned id; } rod_entry_t;   /* kind: 0 absent, 1 match, 2 other name, 3 sub NULL, 4 sub->eventName NULL, 5 NULL vector item */
typedef struct {
	const char *test_name;
	rod_entry_t e[3];
	int         nlen;        /* length of the event name (all names) */
	int         has;         /* rbusMessage_HasListener result */
	int         rm_rc;       /* rbusMessage_RemoveListener result */
	int         add_rc;      /* rbusMessage_AddPrivateListener result */
	int         kind;        /* 0 normal; 1 NULL eventName; 2 NULL eventSubs; 3 NULL handle */
} rod_case_t;

extern rod_case_t rbusOpenDirect_SubAdd_suite[];
extern "C" rbusError_t rbusOpenDirect_SubAdd(rbusHandle_t handle, rtVector eventSubs, char const* eventName);
typedef struct { char op; std::string topic; unsigned id; void *user; } rod_call_t;
extern std::vector<rod_call_t> rod_calls;
extern int rod_has, rod_rm_rc, rod_add_rc;
extern "C" void run_all_tests_rbusOpenDirect_SubAdd(void);
#endif
