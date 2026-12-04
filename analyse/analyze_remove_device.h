/* analyze_remove_device harness types (namespace ard). Own header, kept out of common.h so `make` stays incremental. */
#ifndef ANALYZE_REMOVE_DEVICE_H
#define ANALYZE_REMOVE_DEVICE_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include "common.h"

namespace ard {
#define ARD_EVT_SZ 16384
#define ARD_MAXCMD 16            /* EM_MAX_CMD: usable pcmd slots of the caller (em_ctrl_t::handle_remove_device) */
#define ARD_PCMD_EXTRA 40        /* slots past the caller's array, poisoned by the runner */
#define ARD_MAXDEV 48
#ifndef MIN_MAC_LEN
#define MIN_MAC_LEN 12
#endif
#ifndef EM_MAX_CMD
#define EM_MAX_CMD 16
#endif
#ifndef EM_PARSE_ERR_CONFIG
#define EM_PARSE_ERR_CONFIG (-3)
#endif
typedef unsigned char mac_address_t[6];
typedef char mac_addr_str_t[18];

typedef struct { char name[64]; char buff[0]; } __attribute__((__packed__)) em_subdoc_info_t;
typedef struct { int unused; } em_cmd_params_t;
typedef struct {
    em_cmd_params_t params;
    unsigned char guard[32];           /* members after params (runner poisons it) */
    union { em_subdoc_info_t subdoc; } u;
} em_bus_event_t;

/* stand-ins for the data model (handler body is in analyze_remove_device.cpp) */
class dm_device_t {
public:
    struct { struct { unsigned char mac[6]; } intf; struct { char net_id[16]; } id; int profile; } m_device_info;
};
class dm_easy_mesh_t {
public:
    bool present;                      /* get_data_model() finds a data model for this device */
    unsigned char mac[6];
    static void macbytes_to_string(unsigned char *mac, char *string);
    static void string_to_macbytes(char *key, mac_address_t bmac);
};
class dm_easy_mesh_list_t {
public:
    dm_device_t *get_first_device();
    dm_device_t *get_next_device(dm_device_t *dev);
    dm_easy_mesh_t *get_data_model(const char *net_id, const unsigned char *al_mac);
};
extern int g_ndev;
extern dm_device_t g_devs[ARD_MAXDEV];
extern dm_easy_mesh_t g_dms[ARD_MAXDEV];
extern int g_cmds;
extern int g_live;                 /* commands created and not yet deleted (leak check) */
extern int g_chain;                /* commands per device (base em_cmd_t::clone_for_next chains the orchestration steps) */
extern char g_sum[2048];
class em_cmd_t {
public:
    virtual ~em_cmd_t() {}
    virtual em_cmd_t *clone_for_next() { return NULL; }    /* src/cmd/em_cmd.cpp returns NULL */
};
class em_cmd_remove_device_t : public em_cmd_t {
public:
    int pos;
    unsigned char mac[6];
    em_cmd_remove_device_t(em_cmd_params_t param, dm_easy_mesh_t &dm)
    {   (void)param; g_cmds++; g_live++; pos = 0; memcpy(mac, dm.mac, 6);
        char s[24]; dm_easy_mesh_t::macbytes_to_string(dm.mac, s);
        size_t l = strlen(g_sum); snprintf(g_sum + l, sizeof(g_sum) - l, "%s;", s); }
    ~em_cmd_remove_device_t() { g_live--; }
    em_cmd_t *clone_for_next()
    {   if (pos + 1 >= g_chain) return NULL;
        em_cmd_remove_device_t *c = new em_cmd_remove_device_t(*this);
        c->pos = pos + 1; g_cmds++; g_live++; return c; }
};
class em_ctrl_t;
class dm_easy_mesh_ctrl_t {
public:
    dm_easy_mesh_list_t m_data_model_list;
    int analyze_remove_device(em_bus_event_t *evt, em_cmd_t *pcmd[]);
    int init(const char *path, em_ctrl_t *ctrl, int type) { (void)path; (void)ctrl; (void)type; g_ndev = 0; memset(g_devs, 0, sizeof(g_devs)); memset(g_dms, 0, sizeof(g_dms)); return 0; }
    void put_device(const char *key, const dm_device_t *dev)
    {   (void)key;
        if (g_ndev >= ARD_MAXDEV) return;
        int i = g_ndev++;
        memcpy(g_devs[i].m_device_info.intf.mac, dev->m_device_info.intf.mac, 6);
        snprintf(g_devs[i].m_device_info.id.net_id, sizeof(g_devs[i].m_device_info.id.net_id), "%s", dev->m_device_info.id.net_id);
        memcpy(g_dms[i].mac, dev->m_device_info.intf.mac, 6);
        g_dms[i].present = true; }
    dm_device_t *get_first_device() { return m_data_model_list.get_first_device(); }
    dm_device_t *get_next_device(dm_device_t *dev) { return m_data_model_list.get_next_device(dev); }
};
extern dm_easy_mesh_ctrl_t g_ctrl_obj;

/* stand-ins used by gtest/test_l1_analyze_remove_device.cpp (written for the official tree's em_ctrl_t) */
typedef enum { em_profile_type_1 = 1 } em_profile_type_t;
typedef enum { db_client_type_local = 0 } db_client_type_t;
typedef struct { char name[32]; unsigned char mac[6]; } em_interface_t;
class em_ctrl_t {
public:
    virtual ~em_ctrl_t() {}
    virtual int data_model_init(const char *path) { return g_ctrl_obj.init(path, this, 0); }
    int init(const char *path) { return data_model_init(path); }
    dm_easy_mesh_ctrl_t *get_dm_ctrl() { return &g_ctrl_obj; }
    dm_easy_mesh_t *get_data_model(const char *net_id, const unsigned char *al_mac)
    {   (void)net_id;
        for (int i = 0; i < g_ndev; i++) if (memcmp(g_devs[i].m_device_info.intf.mac, al_mac, 6) == 0) return &g_dms[i];
        return NULL; }
    dm_easy_mesh_t *create_data_model(const char *net_id, const em_interface_t *intf, em_profile_type_t profile)
    {   (void)profile;
        if (g_ndev >= ARD_MAXDEV) return NULL;
        int i = g_ndev++;
        memcpy(g_devs[i].m_device_info.intf.mac, intf->mac, 6);
        snprintf(g_devs[i].m_device_info.id.net_id, sizeof(g_devs[i].m_device_info.id.net_id), "%s", net_id);
        memcpy(g_dms[i].mac, intf->mac, 6);
        g_dms[i].present = true;
        return &g_dms[i]; }
};

typedef struct {
    const char *test_name;
    const char *json;      /* the subdoc text; NULL when gen is used */
    int gen;               /* 1: DeviceList of 33 IDs, 2: 32 IDs (all kept), 3: 40 IDs */
    int ndev;              /* devices in the data model: 02:00:00:00:00:01 .. ndev */
    int expect_num;        /* return value = number of commands built */
    const char *has;       /* substring of the recorded device list that must appear */
    const char *not_has;   /* must NOT appear */
    bool crash;
    int chain;             /* commands per device, 0 = 1 */
} test_case_t;

extern test_case_t suite[];
extern char evt_buf[ARD_EVT_SZ];
extern void *pcmd_buf[ARD_MAXCMD + ARD_PCMD_EXTRA];
extern int g_num;
void construct_input(const test_case_t *tc);
int invoke(void);
void teardown(void);
}
void run_all_tests_analyze_remove_device(void);
#endif
