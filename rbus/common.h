#ifndef RBUS_COMMON_H
#define RBUS_COMMON_H

#include <stddef.h>
#include <pthread.h>
#include <rbus.h>

/* ---- set_filter_value (utils/rbuscli/rbuscli.c) ----
 * want_type: 'I' int32, 'F' single, 'B' boolean, 'S' string (the value must equal arg)
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	const char *arg;
	int         arg_null;
	int         value_null;
	char        want_type;
	long long   want_i;
	double      want_f;
	int         want_b;
	int         last;
} sfv_case_t;

extern sfv_case_t set_filter_value_suite[];
extern "C" void set_filter_value(const char *arg, rbusValue_t value);
extern "C" void run_all_tests_set_filter_value(void);

/* ---- completion (utils/rbuscli/rbuscli.c) ----
 * want = the CORRECT completed line (buf + completion) or NULL when no completion must be offered
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct linenoiseCompletions { size_t len; char **cvec; } linenoiseCompletions;

typedef struct {
	const char *test_name;
	const char *buf;
	int         buf_null;
	const char *want;
	int         last;
} cmp_case_t;

extern cmp_case_t completion_suite[];
extern "C" void completion(const char *buf, linenoiseCompletions *lc);
extern "C" void cmp_capture(const char *line);   /* runner-owned slot that receives the completion line */
extern "C" void run_all_tests_completion(void);

/* ---- hints (utils/rbuscli/rbuscli.c) ----
 * want = the CORRECT returned hint text or NULL when there is no hint
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	const char *buf;
	int         buf_null;
	int         color_null;
	int         bold_null;
	const char *want;
	int         last;
} hnt_case_t;

extern hnt_case_t hints_suite[];
extern "C" char *hints(const char *buf, int *color, int *bold);
extern "C" void run_all_tests_hints(void);

/* ---- rbusValue_ToString (src/rbus/rbus_value.c) ----
 * struct _rbusValue is copied verbatim from rbus_value.c so the handler copy can read v->type / v->d.bytes->posWrite.
 * want = the CORRECT result for an unlimited buffer; with a caller buffer of buflen bytes the correct result is want cut to buflen-1
 * characters + NUL, and NOTHING is written past buflen.   last = 1 -> case breaks the original (crash), runs LAST and unforked */
/* rtRetainable.h needs C11 <stdatomic.h> (atomic_int), which g++ cannot include; the struct is just { atomic_int refCount; } = one int,
 * so the same layout is declared here for struct _rbusValue below */
typedef struct rtRetainable { int refCount; } rtRetainable;
extern "C" {
#include <rtMemory.h>
#include "rtString.h"
#include "rbus_buffer.h"
}

struct _rbusValue
{
    rtRetainable retainable;
    union
    {
        bool                    b;
        char                    c;
        unsigned char           u;
        int8_t                  i8;
        uint8_t                 u8;
        int16_t                 i16;
        uint16_t                u16;
        int32_t                 i32;
        uint32_t                u32;
        int64_t                 i64;
        uint64_t                u64;
        float                   f32;
        double                  f64;
        rbusDateTime_t          tv;
        rbusBuffer_t            bytes;
        struct  _rbusProperty*  property;
        struct  _rbusObject*    object;
    } d;
    rbusValueType_t type;
};

typedef struct {
	const char          *test_name;
	int                  type;        /* rbusValueType_t */
	long long            iv;          /* integer / bool / char / byte payload; for bytes: 1 = value claims posWrite 0x7FFFFFFF */
	double               dv;          /* single / double payload */
	const char          *sv;          /* string payload (NULL = NULL string value) */
	const unsigned char *bv;          /* bytes payload (NULL = NULL bytes value) */
	int                  blen;
	int                  dt[9];       /* datetime: year(tm_year) mon mday hour min sec tzhour tzmin isWest */
	int                  buf_mode;    /* 0 = buf NULL (library allocates), 1 = runner buffer of buflen bytes */
	size_t               buflen;
	const char          *want;        /* NULL = NULL result expected */
	int                  last;
} rvts_case_t;

extern rvts_case_t rvts_suite[];
extern "C" char *harness_rbusValue_ToString(rbusValue_t v, char *buf, size_t buflen);
extern "C" void run_all_tests_rvts(void);

/* ---- rbus_log_handler (utils/rbuscli/rbuscli.c) ----
 * file / message NULL = pass NULL.  min_level = g_logLevel for the case.  last = 1 -> case breaks the original (crash), runs LAST */
typedef struct {
	const char *test_name;
	int         level;
	const char *file;
	int         line;
	int         thread;
	const char *message;
	int         min_level;
	int         last;
} lg_case_t;

extern lg_case_t rbus_log_handler_suite[];
extern "C" void rbus_log_handler(rbusLogLevel level, const char *file, int line, int threadId, char *message);
extern void set_log_level_for_test(int lvl);
extern "C" void run_all_tests_rbus_log_handler(void);

/* ---- execute_discover_component_cmd (utils/rbuscli/rbuscli.c) ----
 * argc = total argc (argv[0], argv[1] + argc-2 elements); elem = text of every element; open_ok / lib_rc / ncomp script the stubs
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	int         argc;
	const char *elem;
	int         open_ok;
	int         lib_rc;
	int         ncomp;
	int         last;
} dcc_case_t;

extern dcc_case_t execute_discover_component_cmd_suite[];
extern "C" void execute_discover_component_cmd(int argc, char *argv[]);
extern int stub_open_ok, stub_calls, stub_cnt, stub_rc, stub_ncomp;
extern const char *stub_elems[];
extern "C" void run_all_tests_execute_discover_component_cmd(void);

/* ---- validate_and_execute_open_n_close_direct_cmd (utils/rbuscli/rbuscli.c) ----
 * name = argv[2] text (NULL = a NULL pointer); open_ok / lib_rc script the stubs; in_hash = the name is already in gDirectHandlesHash
 * last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	int         argc;
	const char *name;
	int         is_open;
	int         open_ok;
	int         lib_rc;
	int         in_hash;
	int         last;
} vdc_case_t;

extern vdc_case_t validate_and_execute_open_n_close_direct_cmd_suite[];
extern "C" void validate_and_execute_open_n_close_direct_cmd(int argc, char *argv[], bool isOpen);
extern int vdc_open_ok, vdc_open_calls, vdc_close_calls, vdc_open_rc, vdc_close_rc;
extern "C" void run_all_tests_validate_and_execute_open_n_close_direct_cmd(void);

/* ---- validate_and_execute_get_cmd (utils/rbuscli/rbuscli.c) ----
 * argc = total argc (argv[0], argv[1] = cmd, then argc-2 names, all with the text elem; elem NULL = NULL argv[2])
 * open_ok / get_rc / getext_rc / nvals script the stubs; last = 1 -> case breaks the original (crash), runs LAST and unforked */
typedef struct {
	const char *test_name;
	int         argc;
	const char *cmd;
	const char *elem;
	int         open_ok;
	int         get_rc;
	int         getext_rc;
	int         nvals;
	int         last;
	int         bad_at;     /* 0 = none; else argv index (2..argc-1) replaced by bad_str */
	const char *bad_str;    /* NULL = a NULL pointer */
} vgc_case_t;

extern vgc_case_t validate_and_execute_get_cmd_suite[];
extern "C" void validate_and_execute_get_cmd(int argc, char *argv[]);
extern int vgc_open_ok, vgc_get_calls, vgc_getext_calls, vgc_get_rc, vgc_getext_rc, vgc_getext_nvals, vgc_getext_cnt;
extern const char *vgc_get_name;
extern const char *vgc_getext_names[];
extern "C" void run_all_tests_validate_and_execute_get_cmd(void);


/* ---- rbusOpenDirect_SubAdd (src/rbus/rbus.c) ---- */
#include <stdint.h>
#include <string>
#include <vector>
extern "C" {
#include <rtVector.h>
#include <rtList.h>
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


/* ---- rbusCloseDirect_SubRemove (src/rbus/rbus.c) ---- */
/* the part of struct _rbusHandle (src/rbus/rbus_handle.h:106) the function touches */
struct _elementNode;
struct _rbusHandle { void *m_connection; void *m_connectionParent; void *subscriptions; pthread_mutex_t handle_subsMutex; struct _elementNode *elementRoot; char *componentName; int32_t componentId; rtVector eventSubs; rtVector messageCallbacks; pthread_mutex_t handle_eventSubsMutex; int m_handleType; rbusTimeoutValues_t timeoutValues; };
typedef struct {
	const char *test_name;
	rod_entry_t e[3];        /* same entry kinds as rbusOpenDirect_SubAdd */
	int         nlen;        /* length of the event name (all names) */
	int         rm_rc;       /* rbusMessage_RemovePrivateListener result */
	int         add_rc;      /* rbusMessage_AddListener result */
	int         kind;        /* 0 normal; 1 NULL eventName; 2 NULL eventSubs; 3 NULL handle */
} rcd_case_t;
typedef struct { char op; std::string topic; unsigned id; void *user; void *conn; } rcd_call_t;

extern rcd_case_t rbusCloseDirect_SubRemove_suite[];
extern "C" rbusError_t rbusCloseDirect_SubRemove(rbusHandle_t handle, rtVector eventSubs, char const* eventName);
extern std::vector<rcd_call_t> rcd_calls;
extern int rcd_rm_rc, rcd_add_rc;
extern "C" void run_all_tests_rbusCloseDirect_SubRemove(void);


/* ---- unregisterTableRow (src/rbus/rbus.c) ---- */
/* elementNode: the REAL layout of src/rbus/rbus_element.h (the real getEmptyElementNode / insertElement allocate and fill it) */
#include <rtTime.h>
typedef struct _elementNode {
	char *name; char *fullName;
	struct _elementNode *parent, *child, *nextSibling, *nextPrune;
	rbusElementType_t type; rbusElementCallbackTable_t cbTable;
	rtList subscriptions;
	char *alias; char *changeComp; rtTime_t changeTime;
	pthread_mutex_t elmMutex;
} elementNode;
typedef struct {
	const char *test_name;
	int         tlen;        /* length of the table instance fullName */
	int         rlen;        /* length of the row instance fullName */
	int         subs;        /* handle->subscriptions non-NULL */
	int         pub_rc;      /* rbusEvent_Publish result */
	int         kind;        /* 0 normal; 1 NULL rowInstElem; 2 NULL handle; 3 row fullName NULL; 4 row parent NULL */
} utr_case_t;
typedef struct { char op; std::string name; void *ptr; int flag; std::string row; } utr_call_t;

extern utr_case_t unregisterTableRow_suite[];
extern "C" void unregisterTableRow(rbusHandle_t handle, elementNode* rowInstElem);
extern std::vector<utr_call_t> utr_calls;
extern int utr_pub_rc;
extern "C" void run_all_tests_unregisterTableRow(void);


/* ---- _get_recursive_partialpath_handler (src/rbus/rbus.c) ---- */
typedef struct { int kind; int pad; } gpp_child_t;   /* kind: 0 none, 1 property getHandler ok, 2 property getHandler fails, 3 property without handler, 4 object with one property below it, 5 row template {i} with a property below it; pad = extra characters in the registered name */
typedef struct {
	const char *test_name;
	int         ntype;       /* 0 object, 1 table with getHandler, 2 table with tableSyncHandler, 3 NULL node, 4 plain table */
	int         npad;        /* extra characters in the node registered name */
	int         qpad;        /* -1 query NULL, else the query is "Device.T." + qpad characters + "." */
	int         tbl_props;   /* properties the table getHandler adds after the partial path one */
	int         tbl_rc;      /* table getHandler result */
	gpp_child_t ch[3];
	int         kind;        /* 0 normal; 1 NULL pCount */
} gpp_case_t;
typedef struct { char op; std::string name; std::string comp; } gpp_call_t;

extern gpp_case_t gpp_suite[];
extern "C" void _get_recursive_partialpath_handler(elementNode* node, char const* query, rbusHandle_t handle, const char* pRequestingComp, rbusProperty_t properties, int *pCount, int level);
extern std::vector<gpp_call_t> gpp_calls;
extern int gpp_tbl_props, gpp_tbl_rc;
extern "C" rbusError_t gpp_table_get(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o);
extern "C" rbusError_t gpp_prop_ok(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o);
extern "C" rbusError_t gpp_prop_fail(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o);
extern "C" rbusError_t gpp_sync(rbusHandle_t h, char const *tableName);
extern "C" void run_all_tests_get_recursive_partialpath_handler(void);


/* ---- _get_recursive_wildcard_handler_internal (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	const char *pre;         /* parameterName = pre + pad characters + post */
	int         pad;
	const char *post;
	int         kind;        /* 0 normal; 1 NULL pCount; 2 NULL handle; 3 NULL parameterName */
} wcd_case_t;

extern wcd_case_t wcd_suite[];
extern "C" rbusError_t _get_recursive_wildcard_handler_internal (rbusHandle_t handle, char const *parameterName, const char* pRequestingComp, rbusProperty_t properties, int *pCount, bool syncParents);
extern std::vector<std::pair<std::string, int> > wcd_lookups;                 /* (name, syncTables) of every retrieveInstanceElementEx call */
extern std::vector<std::pair<std::string, elementNode*> > wcd_map;            /* instance path -> element the stand-in lookup returns */
extern "C" void run_all_tests_get_recursive_wildcard_handler_internal(void);


/* ---- _get_parameter_names_recurse (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         start;       /* start element: 0 Device, 1 Device.Obj, 2 Device.Tbl, 3 Device.Prop, 4 row Device.Tbl.1, 5 Device.TG (table with getHandler), 6 NULL */
	int         depth;       /* requestedDepth */
	int         mode;        /* 0 response message, 1 count, 2 neither */
	int         sync;        /* syncTables */
	int         lpad;        /* >0: Device also has the object LongObj and the property LongProp whose fullName is lpad characters long */
} gpn_case_t;

extern gpn_case_t gpn_suite[];
extern "C" void _get_parameter_names_recurse(rbusHandle_t handle, elementNode* el, int* count, struct _rbusMessage* response, int requestedDepth, int currentDepth, bool syncTables);
extern "C" void run_all_tests_get_parameter_names_recurse(void);


/* ---- _subscribe_callback_handler (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	const char *event;       /* event name in the request */
	int         epad;        /* >0: event = event + epad characters + "." and the table element is registered under that path too */
	int         method;      /* 0 METHOD_SUBSCRIBE, 1 METHOD_UNSUBSCRIBE */
	int         has_payload; /* 0 none, 1 payload message, 2 flag set but no message */
	int         hasFilter;   /* payload carries a relation filter */
	int         publish;     /* publishOnSubscribe */
	int         raw;         /* rawData */
	int         comp;        /* componentId / interval / duration in the payload */
	int         interval;
	int         duration;
	int         impl_rc;     /* subscribeHandlerImpl result */
	unsigned    subid;       /* subscription id it returns */
	int         rows;        /* table rows the stand-in returns */
	int         wc_count;    /* entries the wildcard stand-in counts */
	int         gh;          /* property getHandler: 0 value 42, 1 success without a value, 2 fails */
	int         bad;         /* 0 ok, 1 empty request, 2 event name only */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL request, 3 NULL response, 4 NULL method */
} ssc_case_t;
typedef struct { char op; std::string a; std::string b; } ssc_call_t;

extern ssc_case_t ssc_suite[];
extern "C" void _subscribe_callback_handler (rbusHandle_t handle, struct _rbusMessage* request, struct _rbusMessage** response, char const* method);
extern std::vector<ssc_call_t> ssc_calls;
extern std::vector<std::pair<std::string, elementNode*> > ssc_map;
extern int ssc_impl_rc, ssc_rows, ssc_wc_count, ssc_gh; extern unsigned ssc_subid;
extern "C" rbusError_t ssc_get(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o);
extern "C" void run_all_tests_subscribe_callback_handler(void);


/* ---- _create_direct_connection_callback_handler (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	const char *cn;          /* consumerName = cn + cnpad characters */
	int         cnpad;
	const char *param;       /* paramName */
	const char *conf_pre;    /* consumerToBrokerConf = conf_pre + conf_pad characters + conf_post */
	int         conf_pad;
	const char *conf_post;
	int         bad;         /* 0 ok, 1 request holds only consumerName + pid, 2 request stops before consumerToBrokerConf, 3 empty request */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL request, 3 NULL response, 4 NULL m_connection */
} cdc_case_t;
typedef struct { std::string addr; std::string consumer; std::string param; } cdc_call_t;

extern cdc_case_t cdc_suite[];
extern "C" void _create_direct_connection_callback_handler (rbusHandle_t handle, struct _rbusMessage* request, struct _rbusMessage** response);
extern std::vector<cdc_call_t> cdc_calls;
extern std::vector<std::pair<std::string, elementNode*> > cdc_map;
extern "C" void run_all_tests_create_direct_connection_callback_handler(void);


/* ---- rbus_open (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	const char *name;        /* componentName = name + namepad 'n' characters */
	int         namepad;
	int         reopen;      /* 1: a handle with this name is already open (and the only one) */
	int         others;      /* other handles already open */
	int         conn;        /* broker connection already open before the call (ignored when reopen: the stand-in keeps it) */
	int         broker_rc;   /* rbus_openBrokerConnection result */
	int         reg_rc;      /* rbus_registerObj result */
	int         tmo_rc;      /* rbusHandle_TimeoutValuesInit result */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL componentName, 3 both */
} ropen_case_t;

extern ropen_case_t ropen_suite[];
extern "C" rbusError_t rbus_open(rbusHandle_t* handle, char const* componentName);
extern std::vector<std::string> ropen_calls;
extern std::vector<rbusHandle_t> ropen_list;
extern void *ropen_conn;
extern int ropen_broker_rc, ropen_reg_rc, ropen_tmo_rc;
extern "C" void run_all_tests_rbus_open(void);


/* ---- rbus_close (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         nsubs;       /* consumer subscriptions in eventSubs */
	int         notfound;    /* bit mask: subscription i is reported DESTINATION_NOT_FOUND by the unsubscribe (stays in the vector until rbus_close removes it) */
	int         msgcb;       /* messageCallbacks vector present */
	int         subs;        /* provider side subscriptions object present */
	int         root;        /* element tree present */
	int         unreg_rc;    /* rbus_unregisterObj result */
	int         broker_rc;   /* rbus_closeBrokerConnection result */
	int         others;      /* other handles open */
	int         marker;      /* /tmp/.rbus/<pid>_<id> exists */
	int         compid;      /* componentId */
	int         namepad;     /* componentName = "compA" + namepad 'n' */
	int         nulls;       /* 0 none, 1 NULL handle, 2 handle that is not in the list */
} rclose_case_t;

extern rclose_case_t rclose_suite[];
extern "C" rbusError_t rbus_close(rbusHandle_t handle);
extern std::vector<std::string> rclose_calls;
extern std::vector<rbusHandle_t> rclose_list;
extern int rclose_unreg_rc, rclose_broker_rc;
extern "C" void run_all_tests_rbus_close(void);


/* ---- rbusTable_registerRow (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         tlen;        /* table name length (0: "Device.Tbl."), else "Device." + 'x' padding + "." of exactly this length */
	int         table;       /* the table exists */
	long long   pre;         /* >= 0: a row with this instance number is already registered */
	unsigned    inst;        /* instNum */
	int         alias;       /* 0 NULL, 1 "ali", 2 empty, 3 300 characters */
	int         htype;       /* 0 regular, 1 direct handle type */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL tableName */
	int         twice;       /* call twice with the same arguments */
} rtreg_case_t;

extern rtreg_case_t rtreg_suite[];
extern "C" rbusError_t rbusTable_registerRow(rbusHandle_t handle, char const* tableName, uint32_t instNum, char const* aliasName);
extern std::vector<std::string> rtreg_calls;
extern std::vector<std::pair<std::string, elementNode*> > rtreg_map;
extern "C" void run_all_tests_rbusTable_registerRow(void);


/* ---- rbusTable_getRowNames (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         tlen;        /* table name length (0: "Device.Tbl."), else exactly this many characters ending in '.' */
	int         core_rc;     /* rbus_invokeRemoteMethod2 result */
	int         ret;         /* provider return code in the response */
	int         count;       /* row count written in the response */
	int         rows;        /* rows actually written (instNum, alias) */
	int         alias;       /* 0 all empty, 1 "alias<i>", 2 every other one empty, 3 300 characters */
	int         inst;        /* 0: instNum = i + 1, 1: 0, 2: INT_MAX, 3: negative */
	int         priv;        /* a private (direct) connection exists for the table */
	int         htype;       /* 0 regular, 1 direct handle type */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL tableName, 3 NULL rowNames, 4 handle without connection */
} rgrn_case_t;
typedef struct { std::string table; int32_t a; int32_t b; void *conn; uint32_t timeout; } rgrn_req_t;

extern rgrn_case_t rgrn_suite[];
extern "C" rbusError_t rbusTable_getRowNames(rbusHandle_t handle, char const* tableName, rbusRowName_t** rowNames);
extern std::vector<rgrn_req_t> rgrn_reqs;
extern int rgrn_core_rc, rgrn_ret, rgrn_count, rgrn_rows, rgrn_alias, rgrn_inst;
extern void *rgrn_priv_conn;
extern void (*rgrn_after_response)(struct _rbusMessage*);
extern "C" void run_all_tests_rbusTable_getRowNames(void);


/* ---- _rbus_event_unsubscribe (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         evlen;       /* event name length (0: "Device.Ev"), else exactly this many characters */
	int         interval;
	int         duration;
	int         comp;        /* handle componentId */
	int         filter;      /* subscription has a relation filter */
	int         raw;         /* rawData subscription */
	int         priv;        /* a private (direct) connection exists for the event */
	int         haslist;     /* a "rawdata.<event>" listener exists */
	int         core_rc;     /* rbus_unsubscribeFromEvent result (0, 17 = ENTRY_NOT_FOUND, other) */
	int         insub;       /* the subscription is in handle->eventSubs */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL subInternal, 3 NULL sub, 4 NULL eventName, 5 NULL eventSubs */
} reu_case_t;

extern reu_case_t reu_suite[];
extern "C" rbusError_t _rbus_event_unsubscribe(rbusHandle_t handle, rbusEventSubscriptionInternal_t* subInternal);
extern std::vector<std::string> reu_calls;
extern int reu_core_rc, reu_priv, reu_haslist;
extern void (*reu_after_payload)(struct _rbusMessage*);
extern "C" void run_all_tests_rbus_event_unsubscribe(void);


/* ---- _subscribe_rawdata_handler (src/rbus/rbus.c) ---- */
/* rbusMessage_t, copied from src/rbus/rbus_message.h:42 */
#ifndef RBUS_MESSAGE_H
typedef struct { char const* topic; uint8_t const* data; int length; } rbusMessage_t;
#endif
typedef struct {
	const char *test_name;
	int         evlen;       /* event name length (0: "Device.Ev"), else exactly this many characters */
	int         insub;       /* a matching raw-data subscription is in handle->eventSubs */
	int         dirty;       /* ... and it is marked dirty */
	int         unsub_rc;    /* _rbus_event_unsubscribe result (0, 5 = DESTINATION_NOT_FOUND) */
	int         haslist;     /* rbusMessage_HasListener("rawdata.<event>") after the unsubscribe */
	int         handler;     /* subscription handler set */
	int         len;         /* msg->length */
	int         match_other; /* another, non matching subscription (other interval) is also in the vector */
	int         nulls;       /* 0 none, 1 NULL userData, 2 NULL msg, 3 NULL handle, 4 NULL eventSubs, 5 NULL subscription eventName */
} reh_case_t;

extern reh_case_t reh_suite[];
extern "C" void _subscribe_rawdata_handler(rbusHandle_t handle, rbusMessage_t* msg, void * userData);
extern std::vector<std::string> reh_calls;
extern int reh_unsub_rc, reh_haslist;
extern "C" void reh_handler(rbusHandle_t handle, rbusEventRawData_t const* eventData, rbusEventSubscription_t* subscription);
extern "C" void run_all_tests_subscribe_rawdata_handler(void);


/* ---- rbusEvent_SubscribeRawData (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         evlen;       /* event name length (0: "Device.Ev"), else exactly this many characters */
	int         sub_rc;      /* rbusEvent_SubscribeWithRetries result */
	int         nosub;       /* the (successful) subscribe leaves no subscription in eventSubs */
	int         priv;        /* a private (direct) connection exists for the event */
	int         haslist;     /* a "rawdata.<event>" listener exists */
	int         rem_rc;      /* rbusMessage_RemoveListener result */
	int         add_rc;      /* rbusMessage_AddListener / AddPrivateListener result */
	int         timeout;
	int         htype;       /* 0 regular, 1 direct handle type */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL eventName, 3 NULL handler, 4 NULL eventSubs */
} rsrd_case_t;
typedef struct { std::string text; } rsrd_call_t;

extern rsrd_case_t rsrd_suite[];
extern "C" rbusError_t rbusEvent_SubscribeRawData(rbusHandle_t handle, char const* eventName, rbusEventHandler_t handler, void* userData, int timeout);
extern std::vector<std::string> rsrd_calls;
extern int rsrd_sub_rc, rsrd_nosub, rsrd_priv, rsrd_haslist, rsrd_rem_rc, rsrd_add_rc;
extern void *rsrd_last_sub;
extern void (*rsrd_hook)(void *si, void *sub, void *name);
extern "C" void rsrd_user_handler(rbusHandle_t handle, rbusEvent_t const* event, rbusEventSubscription_t* subscription);
extern "C" void run_all_tests_rbusEvent_SubscribeRawData(void);


/* ---- rbusEvent_SubscribeExRawData (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         n;           /* numSubscriptions (array has max(n,1) entries, at most 3 are used) */
	int         sub_rc[3];   /* rbusEvent_SubscribeWithRetries result per entry */
	int         nosub;       /* bit mask: the successful subscribe leaves no wrapper in eventSubs */
	int         priv;        /* bit mask: a private connection exists for the entry's event */
	int         haslist;     /* bit mask: a "rawdata.<event>" listener exists */
	int         rem_rc;      /* rbusMessage_RemoveListener result */
	int         add_rc[3];   /* rbusMessage_AddListener / AddPrivateListener result per entry */
	int         nohandler;   /* bit mask: entry has no handler */
	int         evlen;       /* entry 0 event name length (0: "Device.Ev0") */
	int         htype;       /* 0 regular, 1 direct handle type */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL subscription, 3 NULL eventName in entry 0 */
	int         spec;        /* 0 full comparison, 1 the result must not be SUCCESS, 2 the earlier entries must be rolled back (unsubex call) */
} rsx_case_t;

extern rsx_case_t rsx_suite[];
extern "C" rbusError_t rbusEvent_SubscribeExRawData(rbusHandle_t handle, rbusEventSubscription_t* subscription, int numSubscriptions, int timeout);
extern std::vector<std::string> rsx_calls;
extern int rsx_sub_rc[3], rsx_nosub, rsx_priv, rsx_haslist, rsx_rem_rc, rsx_add_rc[3], rsx_idx;
extern void *rsx_last_sub;
extern void (*rsx_hook)(void *si, void *sub, void *name);
extern "C" void rsx_user_handler(rbusHandle_t handle, rbusEvent_t const* event, rbusEventSubscription_t* subscription);
extern "C" void run_all_tests_rbusEvent_SubscribeExRawData(void);


/* ---- rbusEvent_UnsubscribeEx (src/rbus/rbus.c) ---- */
typedef struct {
	const char *test_name;
	int         n;           /* numSubscriptions (array has max(n,1) entries, at most 3 are used) */
	int         stored[3];   /* eventSubs content for entry i: 0 none, 1 matching subscription (id 500+i), 2 subscription of another event, 4 subscription whose eventName is NULL */
	int         has;         /* bit mask: a "<id>.<event>" listener exists for entry i */
	int         rm_rc;       /* rbusMessage_RemoveListener result */
	int         unsub_rc[3]; /* _rbus_event_unsubscribe result per entry */
	int         async_rc;    /* _rbus_AsyncSubscribe_remove_subscription result */
	int         evlen;       /* entry 0 event name length (0: "Device.Ev0") */
	int         htype;       /* 0 regular, 1 direct handle type */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL subscription, 3 NULL eventName in entry 0 */
	int         spec;        /* 0 full comparison, 1 the result must not be SUCCESS */
} rus_case_t;

extern rus_case_t rus_suite[];
extern "C" rbusError_t rbusEvent_UnsubscribeEx(rbusHandle_t handle, rbusEventSubscription_t* subscription, int numSubscriptions);
extern std::vector<std::string> rus_calls;
extern int rus_has, rus_rm_rc, rus_unsub_rc[3], rus_async_rc;
extern "C" void run_all_tests_rbusEvent_UnsubscribeEx(void);


/* ---- rbusEvent_PublishRawData (src/rbus/rbus.c) ---- */
/* rbusSubscription_t, copied from src/rbus/rbus_subscriptions.h (TokenChain / rbusFilter_t members as pointers) */
typedef struct _rbusSubscription
{
    char* listener;
    char* eventName;
    int32_t componentId;
    rbusFilter_t filter;
    int32_t interval;
    int32_t duration;
    bool autoPublish;
    void* tokens;
    elementNode* element;
    rtList instances;
    bool rawData;
    uint32_t subscriptionId;
} rbusSubscription_t;
typedef struct {
	const char *test_name;
	int         nsubs;       /* number of subscribers (0..4) */
	int         kind[4];     /* 0 raw ok, 1 not raw data, 2 NULL subscriber data, 3 raw with NULL eventName, 4 raw with NULL listener, 5 raw ok but the core publish fails */
	int         elem;        /* 0 element not found, 1 element with the subscriber list, 2 element without list, 3 handle without element root */
	int         evlen;       /* event name length (0: "Device.Ev") */
	int         datalen;     /* rawDataLen */
	int         send_rc;     /* rbus_sendData result */
	int         htype;       /* 0 regular, 1 direct handle type */
	int         nulls;       /* 0 none, 1 NULL handle, 2 NULL eventData, 3 NULL name */
} rpd_case_t;

extern rpd_case_t rpd_suite[];
extern "C" rbusError_t rbusEvent_PublishRawData(rbusHandle_t handle, rbusEventRawData_t* eventData);
extern std::vector<std::string> rpd_calls;
extern int rpd_send_rc;
extern elementNode *rpd_el;
extern const void *rpd_data;
extern "C" void run_all_tests_rbusEvent_PublishRawData(void);


/* ---- insertElement (src/rbus/rbus_element.c) ---- */
typedef struct {
	const char *test_name;
	const char *pre1;  int pre1type;   /* registered first (NULL: none) */
	const char *pre2;  int pre2type;   /* registered second (NULL: none) */
	const char *name;                  /* element registered by the call under test (NULL name when nulls == 3) */
	int         gen;                   /* > 0: name = "Device." + (gen - 7) characters instead of `name` */
	int         type;                  /* rbusElementType_t of the element */
	int         nulls;                 /* 0 none, 1 NULL root, 2 NULL elem, 3 NULL name */
	int         spec;                  /* 0 compare the tree, 1 name is invalid: NULL and the tree unchanged */
} rie_case_t;

extern rie_case_t rie_suite[];
extern "C" elementNode* insertElement(elementNode* root, rbusDataElement_t* elem);
extern "C" elementNode* getEmptyElementNode(void);
extern std::vector<std::string> rie_calls;
extern "C" void run_all_tests_insertElement(void);

#endif


/* ---- duplicateNode (src/rbus/rbus_element.c) ---- */
typedef struct {
	const char *test_name;
	const char *parent_full;   /* fullName of the parent node */
	int         nsib;          /* existing children of the parent */
	int         shape;         /* source tree: 0 leaf, 1 chain of 3, 2 two levels, 3 chain of 40, 4 five siblings, 5 mixed */
	const char *top_name;      /* name passed to duplicateNode (ignored when gen > 0) */
	int         gen;           /* > 0: name is chosen so that the new top fullName has this length */
	int         type;          /* source node type */
	int         nulls;         /* 0 none, 1 NULL source, 2 NULL parent, 3 NULL name, 4 parent fullName NULL */
} dn_case_t;

extern dn_case_t dn_suite[];
extern "C" elementNode* duplicateNode(elementNode* sourceNode, elementNode* parentNode, char const* name);
extern "C" void run_all_tests_duplicateNode(void);


/* ---- instantiateTableRow (src/rbus/rbus_element.c) ---- */
typedef struct {
	const char *test_name;
	const char *table_full;    /* fullName of the table node (ignored when gen > 0) */
	int         gen;           /* > 0: the table fullName has this length */
	int         npre;          /* children of the table before the row template */
	int         has_tpl;       /* 0: no "{i}" child, 1: row template present */
	int         shape;         /* row template tree: 0 leaf, 1 chain of 3, 2 two levels, 3 five siblings */
	int         nrows;         /* rows already instantiated after the template */
	unsigned    inst;          /* instance number */
	int         alias_kind;    /* 0 NULL, 1 "", 2 "alias", 3 100 characters */
	int         nulls;         /* 0 none, 1 NULL tableNode, 2 a child of the table without name (before the template) */
} itr_case_t;

extern itr_case_t itr_suite[];
extern "C" elementNode* instantiateTableRow(elementNode* tableNode, uint32_t instNum, char const* alias);
extern "C" void run_all_tests_instantiateTableRow(void);


/* ---- rbusHandle_FetchTimeoutFromFile (src/rbus/rbus_handle.c) ---- */
typedef struct {
	const char *test_name;
	const char *content;       /* file content (mode 0) */
	int         clen;          /* content length, -1: strlen(content) */
	int         mode;          /* 0 file with content, 1 missing file, 2 directory, 3 NULL fileName, 4 unreadable file (chmod 000), 5 path of 5000 characters */
	uint32_t    def;           /* default timeout passed in */
	uint32_t    want;          /* the CORRECT result */
} ftf_case_t;

extern ftf_case_t ftf_suite[];
extern "C" uint32_t rbusHandle_FetchTimeoutFromFile(const char* fileName, uint32_t defaultTimeout);
extern "C" void run_all_tests_rbusHandle_FetchTimeoutFromFile(void);


/* ---- rbusHandle_FetchGetTimeout (src/rbus/rbus_handle.c) ---- */
typedef struct {
	const char *test_name;
	int         proglen;       /* length of __progname (>= 0), or -1: use "main" */
	uint32_t    def;           /* handle->timeoutValues.getTimeout */
	int         nulls;         /* 0 none, 1 NULL handle */
	uint32_t    ret;           /* value the file-read stand-in returns */
} fgt_case_t;

extern fgt_case_t fgt_suite[];
extern "C" uint32_t rbusHandle_FetchGetTimeout(rbusHandle_t handle);
extern "C" char *__progname;
extern std::vector<std::string> fgt_calls;
extern "C" void run_all_tests_rbusHandle_FetchGetTimeout(void);


/* ---- rbusHandle_FetchSetTimeout (src/rbus/rbus_handle.c) ---- */
typedef struct {
	const char *test_name;
	int         proglen;       /* length of __progname (>= 0), or -1: use "main" */
	uint32_t    def;           /* handle->timeoutValues.setTimeout */
	int         nulls;         /* 0 none, 1 NULL handle */
	uint32_t    ret;           /* value the file-read stand-in returns */
} fst_case_t;

extern fst_case_t fst_suite[];
extern "C" uint32_t rbusHandle_FetchSetTimeout(rbusHandle_t handle);
extern "C" char *__progname;
extern std::vector<std::string> fst_calls;
extern "C" void run_all_tests_rbusHandle_FetchSetTimeout(void);


/* ---- rbusHandle_FetchGetMultiTimeout (src/rbus/rbus_handle.c) ---- */
typedef struct {
	const char *test_name;
	int         proglen;       /* length of __progname (>= 0), or -1: use "main" */
	uint32_t    def;           /* handle->timeoutValues.getMultiTimeout */
	int         nulls;         /* 0 none, 1 NULL handle */
	uint32_t    ret;           /* value the file-read stand-in returns */
} fgm_case_t;

extern fgm_case_t fgm_suite[];
extern "C" uint32_t rbusHandle_FetchGetMultiTimeout(rbusHandle_t handle);
extern "C" char *__progname;
extern std::vector<std::string> fgm_calls;
extern "C" void run_all_tests_rbusHandle_FetchGetMultiTimeout(void);


/* ---- rbusHandle_FetchSetMultiTimeout (src/rbus/rbus_handle.c) ---- */
typedef struct {
	const char *test_name;
	int         proglen;       /* length of __progname (>= 0), or -1: use "main" */
	uint32_t    def;           /* handle->timeoutValues.setMultiTimeout */
	int         nulls;         /* 0 none, 1 NULL handle */
	uint32_t    ret;           /* value the file-read stand-in returns */
} fsm_case_t;

extern fsm_case_t fsm_suite[];
extern "C" uint32_t rbusHandle_FetchSetMultiTimeout(rbusHandle_t handle);
extern "C" char *__progname;
extern std::vector<std::string> fsm_calls;
extern "C" void run_all_tests_rbusHandle_FetchSetMultiTimeout(void);


/* ---- rbusSubscriptions_loadCache (src/rbus/rbus_subscriptions.c) ---- */
struct _rbusSubscriptions
{
    rbusHandle_t handle;
    elementNode* root;
    char* componentName;
    char* tmpDir;
    rtList subList;
};
typedef struct {
	int lk;        /* listener: 0 "inbox.<pid>" of a live process, 1 dead process, 2 no pid in the name, 3 first byte NUL (empty C string), 4 live process whose /tmp/.rbus file is missing, 5 NUL byte then "inbox.<pid>" (first byte NUL, string continues), 6 "a.b.c.<pid>" live */
	int elen;      /* event name length (without NUL) */
	int cid, interval, duration, autoPublish, sid, raw, hasFilter;
} ls_rec_t;
typedef struct {
	const char *test_name;
	int         nrec;
	ls_rec_t    rec[3];
	int         fmode;     /* 0 regular 0600 file, 1 missing, 2 empty, 3 directory, 4 group-writable 0660, 5 symlink to a good file, 6 64 bytes of garbage, 7 world-writable 0666 */
	int         corrupt;   /* patch applied to record `cidx`: 1 listener type, 2 listener len 0, 3 listener len 256, 4 listener len 60000, 5 event len 0, 6 event len 256, 7 event type, 8 first int type+len wrong,
	                          9 first int len wrong only, 10 first int type wrong only, 11 3 trailing garbage bytes, 12 1 trailing garbage byte */
	int         cidx;      /* record corrupted */
	int         trunc;     /* bytes removed from the end of the file */
	int         nulls;     /* 0 none, 1 NULL subscriptions, 2 NULL tmpDir, 3 NULL componentName */
	int         complen;   /* > 0: component name of this length */
} ls_case_t;

extern ls_case_t ls_suite[];
extern int lc_saves;
extern "C" void rbusSubscriptions_loadCache(struct _rbusSubscriptions* subscriptions);
extern "C" void run_all_tests_rbusSubscriptions_loadCache(void);


/* ---- rbusSubscriptions_saveCache (src/rbus/rbus_subscriptions.c) ---- */
typedef struct {
	int lk;        /* listener: 0 "inbox.1234", 1 NULL, 2 empty string, 3 254 characters, 4 300 characters, 5 the list item itself holds a NULL subscription */
	int ek;        /* eventName: 0 "Device.Ev", 1 NULL, 2 254 characters, 3 300 characters, 4 empty string */
	int cid, interval, duration, autoPublish, sid, raw, filter;
} ss_sub_t;
typedef struct {
	const char *test_name;
	int         nsub;
	ss_sub_t    sub[3];
	int         pre;       /* file before: 0 none, 1 regular 0600 with 500 old bytes, 2 regular 0660, 3 directory, 4 symlink to a 0600 file, 5 regular 0666 */
	int         nulls;     /* 0 none, 1 NULL subscriptions, 2 NULL tmpDir, 3 NULL componentName */
	int         complen;   /* > 0: component name of this length */
} ss_case_t;
extern ss_case_t ss_suite[];
extern "C" void rbusSubscriptions_saveCache(struct _rbusSubscriptions* subscriptions);
extern "C" void run_all_tests_rbusSubscriptions_saveCache(void);


/* ---- rbusValue_ToDebugString (src/rbus/rbus_value.c) ---- */
typedef struct {
	const char *test_name;
	int         kind;     /* 0 "hello" string, 1 int32 -42, 2 boolean true, 3 uint64 max, 4 NONE, 5 type 99, 6 empty string, 7 5000 character string, 8 string "100%s%d%n", 9 char 'A',
	                         10 int16 -1, 11 string 26 characters, 12 string set to NULL, 13 bytes 01 AB, 14 boolean false, 15 uint32 max, 16 int64 min, 17 value NULL */
	int         buf;      /* 0 buf NULL, 1 exact fit (strlen + 1), 2 one byte short, 3 non-NULL buf with buflen 0, 4 buflen 1, 5 buffer larger than needed, 6 buflen 2^32 (256 byte buffer), 7 buflen 2^32 + 5 (256 byte buffer), 8 buflen 2^31 (256 byte buffer) */
} dbg_case_t;
extern dbg_case_t dbg_suite[];
extern "C" char *harness_rbusValue_ToDebugString(rbusValue_t v, char *buf, size_t buflen);
extern "C" void run_all_tests_rbusValue_ToDebugString(void);


/* ---- rbusAsyncSubscribeRetrier_DetermineNextSendTime (src/rbus/rbus_asyncsubscribe.c) ---- */
#include <rtTime.h>
typedef struct AsyncSubscription_t
{
    void* handle;
    void* subscription;
    void* payload;
    int nextWaitTime;
    rtTime_t startTime;
    rtTime_t nextRetryTime;
    int inFlight;
    int cancelled;
} AsyncSubscription_t;
typedef struct {
	int  kind;     /* 0 time = base + off_ms, 1 tv_sec = INT64_MAX, 2 tv_sec = INT64_MIN, 3 NULL list item, 6 epoch (0, 0), 7 year 9999 (tv_sec 253402300799) */
	long off_ms;   /* kind 0: milliseconds relative to "now" */
} dnst_item_t;
typedef struct {
	const char *test_name;
	int         nitems;
	dnst_item_t   item[3];
	int         null_out;   /* 1: nextSendTime pointer is NULL */
} dnst_case_t;
extern dnst_case_t dnst_suite[];
extern "C" rtList* harness_retrier_items(void);
extern "C" int rbusAsyncSubscribeRetrier_DetermineNextSendTime(rtTime_t* nextSendTime);
extern "C" void run_all_tests_rbusAsyncSubscribeRetrier_DetermineNextSendTime(void);


/* ---- AsyncSubscribeRetrier_threadFunc (src/rbus/rbus_asyncsubscribe.c) ---- */
typedef struct tf_retrier_t
{
    rtList items;
    pthread_cond_t condItemAdded;
    pthread_cond_t condItemDone;
    pthread_mutex_t mutexQueue;
    int isRunning;
    int stopping;
    int stopWhenIdle;
    pthread_t threadId;
} tf_retrier_t;
typedef struct {
	const char *test_name;
	int         scn;   /* scenario number, see the runner */
} tf_case_t;
extern tf_case_t tf_suite[];
extern "C" tf_retrier_t* harness_tf_retrier(void);
extern "C" void* AsyncSubscribeRetrier_threadFunc(void* data);
extern "C" int tf_sends, tf_send_mode, tf_sent_locked;
extern "C" void run_all_tests_AsyncSubscribeRetrier_threadFunc(void);


/* ---- rbusAsyncSubscribe_AddSubscription (src/rbus/rbus_asyncsubscribe.c) ---- */
typedef struct ad_retrier_t
{
    rtList items;
    pthread_cond_t condItemAdded;
    pthread_cond_t condItemDone;
    pthread_mutex_t mutexQueue;
    int isRunning;
    int stopping;
    int stopWhenIdle;
    pthread_t threadId;
} ad_retrier_t;
typedef struct {
	const char *test_name;
	int         scn;   /* scenario number, see the runner */
} ad_case_t;
extern ad_case_t ad_suite[];
extern "C" ad_retrier_t* harness_ad_retrier(void);
extern "C" int ad_starts, ad_wakes;
extern "C" void harness_rbusAsyncSubscribe_AddSubscription(rbusEventSubscription_t* subscription, struct _rbusMessage* payload);
extern "C" void run_all_tests_rbusAsyncSubscribe_AddSubscription(void);


/* ---- CreateSpake2PlusInstance (src/rtmessage/rtCipher.c) ---- */
#include <rtMessage.h>
#include <rtError.h>
#define SP_GROUP_DEF   "prime256v1"     /* SPAKE2PLUS_GROUP_P256_SEARCH_NAME  (spake2plus.h is not installed: harness values) */
#define SP_HASH_DEF    "sha256"         /* SPAKE2PLUS_HASH_SHA256_SEARCH_NAME */
#define SP_HMAC_DEF    "hmac"           /* SPAKE2PLUS_HMAC_SEARCH_NAME */
typedef struct {
	const char *test_name;
	int  role;        /* 0 spake2_is_server absent (client), 1 true (server), 2 false, 3 not a bool (number) */
	int  psk;         /* 0 absent, 1 "secret", 3 empty string, 4 not a string (number) */
	int  L;           /* 0 absent, 1 valid base64 (4 bytes), 2 invalid length (3 chars), 3 empty string, 4 not a string, 5 invalid characters "!!!!", 6 valid base64 of 48 bytes */
	int  w0;          /* same codes as L */
	int  id[6];       /* client_id, server_id, auth_data, group_name, evpmd_name, macfunc_name: 0 absent, 1 "val", 2 255 chars, 3 256 chars, 4 300 chars, 5 empty, 6 not a string (number) */
	int  rc_init;     /* spake2plus_init result (0 = ok) */
	int  rc_second;   /* spake2plus_load_L_w0 / spake2plus_pwd_init result (0 = ok) */
	int  null_opts;   /* 1: opts is NULL */
} sp_case_t;
typedef struct { int client_server; } SPAKE2PLUS;   /* stand-in for spake2plus.h (not installed) */
extern sp_case_t sp_suite[];
extern "C" rtError CreateSpake2PlusInstance(rtMessage const opts, SPAKE2PLUS** spake2_ctx);
extern "C" void run_all_tests_CreateSpake2PlusInstance(void);
typedef struct { std::string client, server, auth, group, evp, mac; size_t clen, slen, alen; int cs; } sp_init_rec_t;
extern int sp_init_calls, sp_load_calls, sp_pwd_calls, sp_free_calls, sp_rc_init, sp_rc_second;
extern sp_init_rec_t sp_init_rec;
extern std::string sp_load_L, sp_load_w0, sp_pwd;


/* ---- rtConnection_SendInternal (src/rtmessage/rtConnection.c) ---- */
#include <sys/socket.h>
#include <rtConnection.h>
/* prefix of struct _rtConnection (rtConnection.c:96): SendInternal reads only fd, send_buffer and send_buffer_in_use; the runner allocates this prefix at exact size */
struct _rtConnection
{
  int                     fd;
  struct sockaddr_storage local_endpoint;
  struct sockaddr_storage remote_endpoint;
  uint8_t*                send_buffer;
  int                     send_buffer_in_use;
};
typedef struct {
	const char *test_name;
	int  scn;          /* scenario, see the runner */
	int  topic;        /* 0 "Device.Topic", 1 NULL, 2 255 characters, 3 256, 4 300, 5 empty */
	int  reply;        /* same codes as topic */
	int  payload;      /* payload length: 0, 1, 10, 8192, 60000 */
	unsigned flags;
	unsigned seq;
} si_case_t;
extern si_case_t si_suite[];
extern "C" rtError rtConnection_SendInternal(rtConnection con, uint8_t const* buff, uint32_t n, char const* topic, char const* reply_topic, int flags, uint32_t sequence_number, uint64_t T1, uint64_t T2, uint64_t T3);
extern "C" void run_all_tests_rtConnection_SendInternal(void);


/* ---- _rtConnection_ReadAndDropBytes (src/rtmessage/rtConnection.c) ---- */
typedef struct {
	const char *test_name;
	int          scn;      /* 1 blocking, peer wrote A bytes and shut down its write side; 2 non-blocking, peer left open; 3 blocking, signal (EINTR) interrupts the first recv, data arrives later */
	int          fdmode;   /* 0 the socket fd itself, 1 a closed fd (EBADF), 2 dup'd to fd 1023, 3 fd -1, 4 fd -100, 5 dup'd to fd 1024, 6 dup'd to fd 1100 */
	unsigned int N;        /* bytes_to_read */
	unsigned int A;        /* bytes the peer wrote */
} rd_case_t;
extern rd_case_t rd_suite[];
extern "C" rtError _rtConnection_ReadAndDropBytes(int fd, unsigned int bytes_to_read);
extern "C" void run_all_tests_rtConnection_ReadAndDropBytes(void);


/* ---- rtLogPrintf (src/rtmessage/rtLog.c) ---- */
#include <rtLog.h>
typedef struct {
	const char *test_name;
	int scn;       /* 1 log handler installed (message captured), 2 no handler: line printed to stdout (captured through a temp file) */
	int level;     /* rtLogLevel passed (or an out-of-range value) */
	int modk;      /* module: 0 "mod", 1 NULL, 2 300 characters */
	int filek;     /* file: 0 "/a/b/file.c", 1 NULL, 2 "nodir.c", 3 "dir/" (nothing after the last slash) */
	int fmtk;      /* 0 "%s" with a text of msglen characters, 1 NULL format, 2 "%d" with 42, 3 "%2000d", 4 "x%lsy" with an invalid wide character, 5 "%s" with a NULL argument, 6 "" , 7 "%s%s%s" with three texts of msglen/3 */
	int msglen;    /* length of the formatted text */
	int slevel;    /* sLevel (only for the printed path); default RT_LOG_WARN */
} lp_case_t;
extern lp_case_t lp_suite[];
extern "C" void lp_rtLogPrintf(rtLogLevel level, const char* mod, const char* file, int line, const char* format, ...);
extern "C" void lp_set_handler(rtLogHandler h);
extern "C" void lp_set_level(rtLogLevel l);
extern "C" void run_all_tests_rtLogPrintf(void);


/* ---- rtMessage_SetUInt64 (src/rtmessage/rtMessage.c) ---- */
typedef struct {
	const char *test_name;
	int scn;              /* 1 set + read back, 2 NULL message, 3 NULL name, 4 set the same name twice, 5 set two names, 6 message that already holds other fields, 7 serialized JSON */
	int namek;            /* 0 "value", 1 empty, 2 10000 characters, 3 name with a quote and a backslash, 4 name with UTF-8, 5 "a.b" */
	unsigned long long v; /* value */
	unsigned long long v2;/* second value (scn 4 / 5) */
} su_case_t;
extern su_case_t su_suite[];
extern "C" rtError su_rtMessage_SetUInt64(rtMessage message, const char* name, uint64_t value);
extern "C" void run_all_tests_rtMessage_SetUInt64(void);


/* ---- rtSocketStorage_FromString (src/rtmessage/rtSocket.c) ---- */
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
typedef struct {
	const char *test_name;
	const char *addr;     /* address string (NULL allowed); ignored when gen != 0 */
	int gen;              /* 0 use addr; 1 "tcp://" + host of genlen 'h' + ":1883"; 2 "unix://" + path of genlen 'p'; 3 "tcp://" + host of genlen '1' + ":1883" */
	int genlen;
	int null_ss;          /* pass a NULL sockaddr_storage */
} fs_case_t;
extern fs_case_t fs_suite[];
extern "C" rtError fs_rtSocketStorage_FromString(struct sockaddr_storage* ss, char const* addr);
extern "C" void run_all_tests_rtSocketStorage_FromString(void);


/* ---- rtRouteDirect_SendMessage (src/rtmessage/rtrouteBase.c) ---- */
#include <rtrouteBase.h>
typedef struct {
	const char *test_name;
	int scn;          /* 1 normal blocking socket, 2 NULL client, 3 NULL buffer, 4 non-positive length, 5 closed descriptor, 6 peer closed (EPIPE), 7 fd -1, 8 non-blocking socket with a 2 KB send buffer (partial send), 9 two sends in a row, 10 non-blocking socket whose send buffer is already full */
	int topick;       /* 0 "Device.Topic", 1 empty, 2 255 characters, 3 256 characters without a NUL (unterminated array), 4 "t" */
	int len;          /* payload length (negative / 0 allowed) */
	int raw;          /* rawData flag */
	unsigned sub;     /* subscriptionId */
	int cid;          /* clientID */
} rs_case_t;
extern rs_case_t rs_suite[];
extern "C" rtError rs_rtRouteDirect_SendMessage(const rtPrivateClientInfo* pClient, uint8_t const* pInBuff, int inLength, uint32_t subscriptionId, bool rawData);
extern "C" void run_all_tests_rtRouteDirect_SendMessage(void);


/* ---- rtRouted_ShouldLimitLog (src/rtmessage/rtrouted.c) ---- */
typedef struct { int id; long long adv_ms; } sl_step_t;   /* expression id (0 "A", 1 "B", 2 "", 3 126 chars, 4 127 chars, 5 128 chars, 6 300 chars, 7 300 chars differing late, 9 NULL), clock advance before the call */
typedef struct {
	const char *test_name;
	int no_reset;       /* 1: the first call of the process (nothing is primed before it) */
	int nsteps;
	sl_step_t st[8];
} sl_case_t;
extern sl_case_t sl_suite[];
extern long long sl_clock_ms;   /* fake clock used by the handler's rtTime_Now */
extern "C" bool sl_rtRouted_ShouldLimitLog(char const* pTopicExpression);
extern "C" void run_all_tests_rtRouted_ShouldLimitLog(void);


/* ---- rtRouted_ForwardMessage (src/rtmessage/rtrouted.c) ---- */
typedef struct {
	const char *test_name;
	int scn;         /* 1 normal, 2 NULL subscription, 3 NULL subscription->client, 4 NULL client->send_buffer, 5 NULL hdr, 6 NULL buff with n>0, 7 NULL sender, 8 closed fd, 9 peer closed, 10 non-blocking full buffer,
	                    11 non-blocking 2 KB send buffer (partial send), 12 reply topic not terminated and T1..T5 all non-zero, 13 fd -1, 14 traffic monitor enabled, 15 two forwards, 16 n negative */
	int topick;      /* hdr->topic: 0 "Device.Topic", 1 empty, 2 255 chars, 3 256 non-NUL bytes */
	int rtopick;     /* hdr->reply_topic: 0 "Reply.Topic", 1 empty, 2 255 chars, 3 256 non-NUL bytes */
	int n;           /* bytes passed to the function */
	int plen;        /* hdr->payload_length (-1: same as n) */
	unsigned flags;  /* hdr->flags */
	unsigned sub;    /* subscription->id */
} fm_case_t;
extern fm_case_t fm_suite[];
extern int fm_g_enable_traffic_monitor;
extern int fm_monitor_calls;
extern int fm_printinfo_calls;
extern "C" rtError fm_rtRouted_ForwardMessage(rtConnectedClient* sender, rtMessageHeader* hdr, uint8_t const* buff, int n, rtSubscription* subscription);
extern "C" void run_all_tests_rtRouted_ForwardMessage(void);


/* ---- rtRouted_RegisterNewClient (src/rtmessage/rtrouted.c) ---- */
typedef struct {
	const char *test_name;
	int fam;       /* 1 AF_INET, 2 AF_UNIX, 3 AF_INET6, 4 AF_UNSPEC, 5 NULL remote endpoint, 6 AF_INET with every other byte of the storage 0x41 */
	int plen;      /* AF_UNIX path length; -1: 108 non-NUL bytes (no terminator inside sun_path); -2: the whole storage after the family is non-NUL */
	int ip;        /* AF_INET address: 0 127.0.0.1, 1 255.255.255.255, 2 0.0.0.0, 3 10.20.30.40 */
	int port;      /* AF_INET port (host order) */
	int fd;        /* descriptor number passed (only stored, never used) */
	int count;     /* number of registrations */
} rn_case_t;
extern rn_case_t rn_suite[];
extern rtVector rn_gClients;
extern "C" void rn_rtRouted_RegisterNewClient(int fd, struct sockaddr_storage* remote_endpoint);
extern "C" void run_all_tests_rtRouted_RegisterNewClient(void);


/* ---- main (src/rtmessage/rtrouted.c): command line option parsing and the socket_name[] array ---- */
typedef struct {
	const char *test_name;
	const char *args;       /* '|' separated arguments after argv[0] ("" = none) */
	int n;                  /* expected number of listener names (after the unix one was moved to the front) */
	const char *names;      /* the expected names joined by '|' */
	int fg;                 /* expected run_in_foreground */
	int nodelay;            /* expected use_no_delay */
	const char *cfg;        /* expected config_file */
	int level;              /* expected last rtLog_SetLevel value, -1: not called, -2: called with the unchanged level */
	int routes;             /* expected number of debug routes added by -r */
	int help;               /* expected number of rtRouted_PrintHelp calls */
} mn_case_t;
typedef struct {
	int num_listeners;
	const char *names[8];
	int run_in_foreground;
	int use_no_delay;
	const char *config_file;
} mn_out_t;
extern mn_case_t mn_suite[];
extern rtVector mn_gRoutes;
extern int mn_level_calls, mn_last_level, mn_help_calls;
extern "C" void mn_rtLog_SetLevel(rtLogLevel level);
extern "C" void mn_main_options(int argc, char* argv[], mn_out_t* out);
extern "C" void run_all_tests_main_rtrouted(void);


/* ---- rtConnection_ConnectAndRegister (src/rtmessage/rtConnection.c) ---- */
typedef struct {
	const char *test_name;
	int kind;      /* remote: 1 unix listener, 2 inet 127.0.0.1 listener, 3 unix path nobody listens on, 4 inet port nobody listens on, 5 family AF_UNSPEC (never set), 6 unix listener with a 99 char path */
	int first;     /* 1: first connection (con->fd == -1), 0: reconnect (con->fd is an open connected socket) */
	int rt;        /* reconnect_time argument: 0 newer than con->reconnect_time, 1 older, 2 NULL, 3 equal */
	int inprog;    /* 1: con->reconnect_in_progress is already 1 (another thread); a helper clears it after 300 ms */
	int nlisten;   /* number of listeners in use, spread over the table */
	int nullexpr;  /* in-use listener with a NULL expression (index into the used ones), -1 none */
	int retries;   /* con->max_retries */
	int scn;       /* 0 normal, 1 NULL connection, 2 socket() fails with EMFILE (reconnect path) */
} cr_case_t;
extern cr_case_t cr_suite[];
extern int cr_sent_count;
extern char cr_sent_expr[256][64];
extern int cr_sent_id[256];
extern int cr_sent_add[256];
extern char cr_sent_topic[256][64];
struct _cr_conn;
extern "C" rtError cr_rtConnection_ConnectAndRegister(struct _cr_conn* con, rtTime_t* reconnect_time);
extern "C" void run_all_tests_rtConnection_ConnectAndRegister(void);


/* ---- check_router (src/rtmessage/rtConnection.c) ---- */
typedef struct {
	const char *test_name;
	int kind;     /* remote endpoint: 1 AF_INET 127.0.0.1:10001, 2 AF_INET 10.1.2.3:80, 3 AF_UNIX /tmp/rtrouted, 4 AF_UNIX path with shell metacharacters, 5 AF_INET6 ::1, 6 AF_UNIX 99 char path, 7 AF_UNSPEC */
	int nullcon;  /* 1: con is NULL */
	int lib;      /* 1 libsecure_wrapper.so can be opened, 0 dlopen fails */
	int sym;      /* 1 v_secure_system found, 0 dlsym fails */
	int ping_rc;  /* result of the stand-in v_secure_system */
} ck_case_t;
extern ck_case_t ck_suite[];
struct _cr_conn;
extern "C" void ck_check_router(struct _cr_conn* con);
extern int ck_lib, ck_sym, ck_ping_rc;
extern int ck_open_calls, ck_sym_calls, ck_close_calls, ck_ping_calls, ck_reconnect_calls;
extern char ck_open_path[256], ck_cmd[512];
extern void *ck_reconnect_time_ptr, *ck_reconnect_con;
extern "C" void run_all_tests_check_router(void);


/* ---- logTreeTopic (src/rtmessage/rtRoutingTree.c) ---- */
#include <string>
#include <vector>
typedef struct {
	const char *test_name;
	int kind;      /* 1 root, 2 topic with parent + fullName, 3 root with flat children, 4 chain, 6 NULL topic, 7/8 NULL route entry in routeList/routeList2, 9 NULL child entry, 10 parent set but fullName NULL */
	int n1;        /* routes in routeList */
	int n2;        /* routes in routeList2 */
	int namelen;   /* fullName length (kind 2) */
	int kids;      /* children (kind 3, 9) / chain depth (kind 4) */
	int lists;     /* 1: the lists exist even when empty */
} lt_case_t;
extern lt_case_t lt_suite[];
struct rtTreeTopic;
extern "C" void lt_logTreeTopic(struct rtTreeTopic* topic, int depth);
extern std::vector<std::string> lt_lines;
extern "C" void run_all_tests_logTreeTopic(void);


/* ---- rtRouted_TransactionTimingDetails (src/rtmessage/rtrouted.c, MSG_ROUNDTRIP_TIME) ---- */
typedef struct {
	const char *test_name;
	int tset;      /* 1 typical, 2 all zero, 3 T5 < T1, 4 T5 == T1, 5 all UINT64_MAX, 6 T1 max T5 0, 7 nsec 999999999, 8 just before midnight */
	int topic;     /* 0 text, 1 empty, 2 255 chars, 3 unterminated (rest of header text), 4 unterminated + whole header non-NUL */
	int reply;     /* same codes for reply_topic */
	int clock;     /* 0 normal, 1 uptime > wall clock, 2 uptime 0 */
	int nullhdr;   /* 1: NULL header */
} tt_case_t;
extern tt_case_t tt_suite[];
extern long long tt_now_sec, tt_uptime_sec;
extern std::vector<std::string> tt_lines;
extern "C" void run_all_tests_rtRouted_TransactionTimingDetails(void);


/* ---- rtRouted_SendMessage (src/rtmessage/rtrouted.c) ---- */
typedef struct {
	const char *test_name;
	int kind;   /* scenario, see construct_rtRouted_SendMessage.cpp */
	int a;      /* payload text length / token count / topic length */
	int b;      /* spare */
} sm_case_t;
extern sm_case_t sm_suite[];
extern int sm_print_calls;
extern "C" void run_all_tests_rtRouted_SendMessage(void);


/* ---- main (src/rtmessage/rtsub.c, command line part) ---- */
typedef struct {
	const char *test_name;
	const char *args;   /* arguments after the program name, '|' separated; "<empty>" = empty string, "~N" = N characters */
	int argc_mode;      /* 0 real argc, 1 argc 0 with argv = {NULL}, 2 argc 1 with more arguments behind */
} ts_case_t;
extern ts_case_t ts_suite[];
struct ts_exit_exc { int code; };
extern std::string ts_router, ts_expr;
extern int ts_dump, ts_expr_set, ts_level_calls, ts_exit_code;
extern "C" void ts_main_options(int argc, char* argv[]);
extern "C" void run_all_tests_main_rtsub(void);
