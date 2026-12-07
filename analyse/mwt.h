/* mwt.h - plumbing for the memwraptool_event_webconfig_set_data harness
 * (OneWifi source/apps/memwraptool/wifi_memwraptool.c).  Stand-in structs carry only the members the function touches. */
#ifndef MWT_H
#define MWT_H
#include <stddef.h>
#include <stdbool.h>

typedef struct {
    unsigned int rss_check_interval;
    unsigned int rss_threshold;
    unsigned int rss_maxlimit;
    unsigned int heapwalk_duration;
    unsigned int heapwalk_interval;
    bool enable;
} __attribute__((packed)) memwraptool_config_t;

typedef struct { bool memwraptool_app_rfc; } wifi_rfc_dml_parameters_t;
typedef struct { struct { union { memwraptool_config_t memwraptool; } u; } data; } wifi_app_t;
typedef struct { struct { struct { memwraptool_config_t memwraptool; } global_parameters; } config; } webconfig_subdoc_decoded_data_t;
typedef struct { int type; union { webconfig_subdoc_decoded_data_t decoded; } u; } webconfig_subdoc_data_t;

#define MWT_SUBDOC_MEMWRAPTOOL 1
#define MWT_SUBDOC_OTHER       2
#define MWT_CMD_SZ  256     /* = sizeof(cmd) */
#define MWT_PAD     64

typedef struct {
    const char *test_name;
    int          type;             /* 1 memwraptool subdoc, 2 other subdoc */
    unsigned int old_v[5];         /* app state: check_interval, threshold, maxlimit, duration, interval */
    bool         old_en;
    unsigned int new_v[5];         /* received config, same order */
    bool         new_en;
    bool         rfc;              /* memwraptool_app_rfc */
    int          sys_ret;          /* v_secure_system_fn return value */
    bool         malloc_fail;      /* the config malloc fails */
} mwt_case_t;

extern mwt_case_t mwt_suite[];
extern char   mwt_cmd_slot[MWT_CMD_SZ + MWT_PAD];
extern char   mwt_apps_buf[sizeof(wifi_app_t) + MWT_PAD];
extern char   mwt_doc_buf[sizeof(webconfig_subdoc_data_t) + MWT_PAD];
extern wifi_rfc_dml_parameters_t mwt_rfc;
extern char   mwt_rfc_buf[sizeof(wifi_rfc_dml_parameters_t) + MWT_PAD];
extern int    mwt_sys_calls, mwt_sys_ret, mwt_malloc_fail, mwt_allocs, mwt_frees;
extern char   mwt_sys_cmd[3][MWT_CMD_SZ];
extern size_t mwt_cmd_len;

extern "C" int mwt_call(wifi_app_t *apps, void *arg);
void construct_memwraptool_event_webconfig_set_data_input(const mwt_case_t *tc);
int  test_memwraptool_event_webconfig_set_data(const mwt_case_t *tc);
extern "C" void run_all_tests_memwraptool_event_webconfig_set_data(void);
#endif
