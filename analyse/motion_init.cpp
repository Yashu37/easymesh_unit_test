/*
 * HANDLER: motion_init
 *
 * motion_init is copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c except the marked fix blocks (start fix N / end fix N); motion_start_fn / motion_stop_fn are verbatim.  Local array: dataElements[5] (bus_data_element_t),
 * registered with num_elements = sizeof(dataElements)/sizeof(bus_data_element_t); the registration stand-in copies num_elements elements out of it, so an over-count is caught by the stack
 * redzone.  The RUNNER poisons the caller-owned app structure (past sizeof) and the controller / csi app stand-ins.  Scaffolding: queue_create / queue_destroy with a live counter,
 * get_wifictrl_obj, get_app_by_inst, app_init, bus descriptor (open / register recorders), sigaction recorder; the bus handlers are placeholders (only their identity is checked).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <signal.h>
#include "mmi.h"

#define WIFI_APPS 0
#define RETURN_OK 0
#define RETURN_ERR -1
#define __FUNCTION__ __func__
#define WIFI_CSI_TABLE                      "Device.WiFi.X_RDK_CSI.{i}."
#define WIFI_CSI_DATA                       "Device.WiFi.X_RDK_CSI.{i}.data"
#define WIFI_CSI_CLIENTMACLIST              "Device.WiFi.X_RDK_CSI.{i}.ClientMaclist"
#define WIFI_CSI_ENABLE                     "Device.WiFi.X_RDK_CSI.{i}.Enable"
#define WIFI_CSI_NUMBEROFENTRIES            "Device.WiFi.X_RDK_CSI.{i}.NumberOfEntries"
typedef enum { wifi_app_inst_csi = 1, wifi_app_inst_motion } wifi_app_inst_t;
static void mmi_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mmi_print
#define wifi_util_info_print  mmi_print
#define wifi_util_error_print mmi_print

static queue_t *queue_create(void) { mmi_qcreates++; if (mmi_q_fail == mmi_qcreates) return NULL; mmi_qlive++; return (queue_t *)calloc(1, sizeof(queue_t)); }
static void queue_destroy(queue_t *q) { mmi_qlive--; free(q); }
static wifi_ctrl_t *get_wifictrl_obj(void) { return mmi_ctrl_null ? NULL : (wifi_ctrl_t *)mmi_ctrl_buf; }
static wifi_app_t *get_app_by_inst(wifi_apps_mgr_t *m, int inst) { (void)m; (void)inst; return mmi_csi_null ? NULL : (wifi_app_t *)mmi_csiapp_buf; }
static int app_init(wifi_app_t *app, unsigned int f) { mmi_appinit_calls++; mmi_appinit_flag = f; mmi_appinit_app = app; return mmi_appinit_ret; }
static int mmi_bus_open(bus_handle_t *h, const char *n) { mmi_open_calls++; snprintf(mmi_open_name, sizeof(mmi_open_name), "%s", n); if (mmi_open_rc == 0) *h = 0x77; /* opened handle (non-zero), as the Linux backend keeps it with is_bus_init */ return mmi_open_rc; }
static int mmi_bus_reg(bus_handle_t *h, bus_data_element_t *e, uint32_t n) { mmi_reg_calls++; mmi_reg_n = n; memcpy(mmi_reg_snap, e, (n < 8 ? n : 8) * sizeof(bus_data_element_t)); return mmi_reg_rc; }
static int mmi_bus_close(bus_handle_t *h) { mmi_close_calls++; mmi_close_handle = h; return mmi_close_rc; }   /* like the Linux backend: the handle is freed but its fields are left as they are */
static bus_desc_t mmi_desc = { mmi_bus_open, mmi_bus_reg, mmi_bus_close };
static bus_desc_t *get_bus_descriptor(void) { return &mmi_desc; }
static int mmi_sigaction(int sig, const struct sigaction *a, struct sigaction *o) { mmi_sig_calls++; mmi_sig_num = sig; mmi_sig_handler = (void *)a->sa_handler; (void)o; return 0; }
#define sigaction(a, b, c) mmi_sigaction(a, b, c)
/* placeholders for the bus handlers referenced by the element table */
static void csi_table_addrowhandler(void) {}
static void csi_table_removerowhandler(void) {}
static void eventHandler(void) {}
static void csi_get_handler(void) {}
static void csi_set_handler(void) {}
extern "C" void mmi_handler_ids(mmi_fn_t *v) { v[0] = csi_table_addrowhandler; v[1] = csi_table_removerowhandler; v[2] = eventHandler; v[3] = csi_get_handler; v[4] = csi_set_handler; }
static void pipeSignalHandler(int sig) { (void)sig; }

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
int motion_start_fn(void* wifi_app, unsigned int ap_index, mac_addr_t mac_addr, int sounding_app)
{
    return 0;
}

int motion_stop_fn(void* wifi_app, unsigned int ap_index, mac_addr_t mac_addr, int sounding_app)
{
    return 0;
}

int motion_init(wifi_app_t *app, unsigned int create_flag)
{
    bus_error_t  rc = bus_error_success;
    uint32_t num_elements = 0;
    char *component_name = "WifiAppsMotion";

    /* ---------- start fix 1: app is dereferenced (app->data...) without a NULL check ---------- */
    if (app == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }
    /* ---------- end fix 1 */

    bus_data_element_t dataElements[] = {
        { WIFI_CSI_TABLE, bus_element_type_table,
            { NULL, NULL, (mmi_fn_t)csi_table_addrowhandler, (mmi_fn_t)csi_table_removerowhandler, NULL, NULL}, slow_speed, ZERO_TABLE,
            { bus_data_type_object, false, 0, 0, 0, NULL } },
        { WIFI_CSI_DATA, bus_element_type_event,
            { NULL, NULL, NULL, NULL, (mmi_fn_t)eventHandler, NULL}, slow_speed, ZERO_TABLE,
            { bus_data_type_bytes, false, 0, 0, 0, NULL } },
        { WIFI_CSI_CLIENTMACLIST, bus_element_type_property,
            { (mmi_fn_t)csi_get_handler, (mmi_fn_t)csi_set_handler, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
            { bus_data_type_string, true, 0, 0, 0, NULL } },
        { WIFI_CSI_ENABLE, bus_element_type_property,
            { (mmi_fn_t)csi_get_handler, (mmi_fn_t)csi_set_handler, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
            { bus_data_type_boolean, true, 0, 0, 0, NULL } },
        { WIFI_CSI_NUMBEROFENTRIES, bus_element_type_property,
            { (mmi_fn_t)csi_get_handler, NULL, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
            { bus_data_type_uint32, true, 0, 0, 0, NULL } }
    };

    //Creating named Pipe.
    struct sigaction new_action;
    memset(&new_action, 0, sizeof(struct sigaction));
    new_action.sa_handler = pipeSignalHandler;
    sigaction(SIGPIPE, &new_action, NULL);

    wifi_app_t *csi_app = NULL;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    wifi_apps_mgr_t *apps_mgr = &ctrl->apps_mgr;
    if (apps_mgr == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    csi_app = get_app_by_inst(apps_mgr, wifi_app_inst_csi);
    if (csi_app == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s:%d NULL CSI app instance\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    app->data.u.motion.csi_app = csi_app;
    app->data.u.motion.csi_fns.csi_start_fn = motion_start_fn;
    app->data.u.motion.csi_fns.csi_stop_fn = motion_stop_fn;
    pthread_mutex_init(&app->data.u.motion.lock, NULL);
    app->data.u.motion.csi_data_queue = queue_create();
    if (app->data.u.motion.csi_data_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: NULL queue Pointer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    app->data.u.motion.csi_session_queue = queue_create();
    if (app->data.u.motion.csi_session_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: NULL queue Pointer\n", __func__, __LINE__);
        /* ---------- start fix 2a: the data queue created above leaked on every error return below ---------- */
        queue_destroy(app->data.u.motion.csi_data_queue);
        app->data.u.motion.csi_data_queue = NULL;
        /* ---------- end fix 2a */
        return RETURN_ERR;
    }

    app->data.u.motion.paused = false;

    if (app_init(app, create_flag) != 0) {
        /* ---------- start fix 2b: free both queues ---------- */
        queue_destroy(app->data.u.motion.csi_session_queue);
        queue_destroy(app->data.u.motion.csi_data_queue);
        app->data.u.motion.csi_session_queue = NULL;
        app->data.u.motion.csi_data_queue = NULL;
        /* ---------- end fix 2b */
        return RETURN_ERR;
    }
    wifi_util_info_print(WIFI_APPS, "%s:%d: Init Motion\n", __func__, __LINE__);

    rc = (bus_error_t)get_bus_descriptor()->bus_open_fn(&app->data.u.motion.handle, component_name);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_APPS, "%s:%d bus: bus_open_fn open failed for component:%s, rc:%d\n",
            __func__, __LINE__, component_name, rc);
        /* ---------- start fix 2c: free both queues ---------- */
        queue_destroy(app->data.u.motion.csi_session_queue);
        queue_destroy(app->data.u.motion.csi_data_queue);
        app->data.u.motion.csi_session_queue = NULL;
        app->data.u.motion.csi_data_queue = NULL;
        /* ---------- end fix 2c */
        return RETURN_ERR;
    }

    num_elements = (sizeof(dataElements)/sizeof(bus_data_element_t));
    rc = (bus_error_t)get_bus_descriptor()->bus_reg_data_element_fn(&app->data.u.motion.handle, dataElements, num_elements); 
    if (rc != bus_error_success) {
        wifi_util_dbg_print(WIFI_APPS,"%s:%d bus_reg_data_element_fn failed\n", __func__, __LINE__);
        /* ---------- start fix 3: a failed element registration was only logged and motion_init still returned RETURN_OK; report it, close the bus handle opened above (PR review) and free both queues ---------- */
        if (get_bus_descriptor()->bus_close_fn(&app->data.u.motion.handle) == bus_error_success) {
            /* the closed handle (and is_bus_init) must not stay behind: a later motion_init() retry would see a stale "already open" handle */
            memset(&app->data.u.motion.handle, 0, sizeof(app->data.u.motion.handle));
        }
        queue_destroy(app->data.u.motion.csi_session_queue);
        queue_destroy(app->data.u.motion.csi_data_queue);
        app->data.u.motion.csi_session_queue = NULL;
        app->data.u.motion.csi_data_queue = NULL;
        return RETURN_ERR;
        /* ---------- end fix 3 */
    } else {
        wifi_util_info_print(WIFI_APPS,"%s:%d Apps bus_reg_data_element_fn success\n", __func__, __LINE__);
    }

    return RETURN_OK;
}

extern "C" int mmi_call(wifi_app_t *app, unsigned int flag) { return motion_init(app, flag); }
