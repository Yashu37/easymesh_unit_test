/*
 * HANDLER: client_sample_add
 *
 * client_sample_add, client_id_get, client_alloc and client_get_or_alloc are copied VERBATIM from OneWifi source/apps/sm/sm_client_cache.c (static there; fix 1 in client_alloc); queue_push, queue_destroy, hash_map_put,
 * hash_map_get, hash_map_create, hash_map_cleanup, hash_map_destroy and hash_map_count are copied from source/utils/collection.c (hash_map_put carries fix 2).  client_hal_to_sample and its helpers are the FIXED
 * copies from the client_hal_to_sample harness (their own findings #48-#52 are not repeated here).  dpp_client_record_alloc follows lib/datapipeline/dppline.c; ds_dlist is a minimal stand-in.
 * Local array: client_id (sm_client_id_t = char[22]) filled by client_id_get with snprintf (bounded) and copied with memcpy / strdup; an auto array (stack redzone).  Allocation recorder: malloc /
 * calloc / strdup / free are macros that count the allocations of the handler chain, can fail the n-th one (mca_fail_at) and keep a registry of live blocks so the runner can report leaks.  The
 * caller-owned cache, ssid, ifname, dev3 and conn_info buffers are POISONED past their sizes by the runner.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mca.h"

#define RETURN_OK 0
#define RETURN_ERR -1
#define WIFI_SM 0
#define WIFI_APPS 0
#define WIFI_CTRL 0
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
static void mca_print(int m, const char *fmt, ...) { char sc[4096]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mca_print
#define wifi_util_info_print  mca_print
#define wifi_util_error_print mca_print
#define CHECK_NULL(X)          \
    do  {                      \
        if ((X) == NULL) {     \
            wifi_util_error_print(WIFI_APPS, "%s:%d: %s is NULL\n", __func__, __LINE__, #X); \
            return RETURN_ERR; \
        }                      \
    } while (0)

int mca_mgr_null;
static wifi_mgr_t *get_wifimgr_obj(void) { return mca_mgr_null ? NULL : (wifi_mgr_t *)mca_mgr_buf; }


/* ---- allocation recorder (the handler chain below uses these through the macros) ---- */
static int mca_alloc_n, mca_fail_at, mca_fail_sample, mca_nlive; static void *mca_live[512]; int mca_samples_live;
static void *mca_reg(void *p) { if (p && mca_nlive < 512) mca_live[mca_nlive++] = p; return p; }
static void *mca_malloc(size_t n) { if (++mca_alloc_n == mca_fail_at) return NULL; return mca_reg(malloc(n)); }
static void *mca_calloc(size_t a, size_t b) { if (++mca_alloc_n == mca_fail_at) return NULL; return mca_reg(calloc(a, b)); }
static char *mca_strdup(const char *s) { if (++mca_alloc_n == mca_fail_at) return NULL; return (char *)mca_reg(strdup(s)); }
static void mca_free(void *p) { for (int i = 0; i < mca_nlive; i++) if (mca_live[i] == p) { mca_live[i] = mca_live[--mca_nlive]; break; } free(p); }
#define malloc(n)     mca_malloc(n)
#define calloc(a, b)  mca_calloc(a, b)
#define strdup(s)     mca_strdup(s)
#define free(p)       mca_free(p)

/* ---- ds_dlist stand-in (init with the node offset, insert_tail) ---- */
#define ds_dlist_init(list, type, elem) do { (list)->a = (list)->b = NULL; (list)->n = offsetof(type, elem); } while (0)
static inline void ds_dlist_insert_tail(ds_dlist_t *list, void *data)
{
    ds_dlist_t *node = (ds_dlist_t *)((char *)data + list->n);
    node->a = NULL; node->b = list->b;
    if (list->b) ((ds_dlist_t *)((char *)list->b + list->n))->a = data; else list->a = data;
    list->b = data;
}

/* ---- dppline.c ---- */
static dpp_client_record_t* dpp_client_record_alloc()
{
    if (mca_fail_sample) return NULL;
    dpp_client_record_t *record = (dpp_client_record_t *)(malloc)(sizeof(dpp_client_record_t));
    if (record == NULL) return NULL;
    memset(record, 0, sizeof(dpp_client_record_t));
    mca_samples_live++;
    return record;
}
static inline void dpp_client_record_free(dpp_client_record_t *record)
{
    if (NULL != record) {
        mca_samples_live--;
        (free)(record);
    }
}
#define TOTAL_INTERFACES(num_iface, wifi_prop) {\
    do {\
        num_iface = 0;\
        for(UINT i = 0; i < wifi_prop->numRadios*MAX_NUM_VAP_PER_RADIO; ++i) {\
            if ((wifi_prop->interface_map[i].interface_name[0] != '\0') && (wifi_prop->interface_map[i].vap_name[0] != '\0')) {\
                ++num_iface;\
            }\
        }\
    } while (0);\
}
#define NAME_FREQUENCY_2_4_G "2g"
#define NAME_FREQUENCY_5_G "5g"
#define NAME_FREQUENCY_6_G "6g"
#define NAME_FREQUENCY_5H_G "5gh"
#define NAME_FREQUENCY_5L_G "5gl"
#define RADIO_TYPE_STR_2G "2.4G"
#define RADIO_TYPE_STR_5G "5G"
#define RADIO_TYPE_STR_5GL "5GL"
#define RADIO_TYPE_STR_5GU "5GU"
#define RADIO_TYPE_STR_6G "6G"

/* --- copied verbatim from lib/datapipeline/dpp_types.h --- */
static inline char * radio_get_name_from_type(
                radio_type_t                radio_type)
{
    switch (radio_type)
    {
        case RADIO_TYPE_2G:
            return (char *)RADIO_TYPE_STR_2G;
            break;
        case RADIO_TYPE_5G:
            return (char *)RADIO_TYPE_STR_5G;
            break;
        case RADIO_TYPE_5GL:
            return (char *)RADIO_TYPE_STR_5GL;
            break;
        case RADIO_TYPE_5GU:
            return (char *)RADIO_TYPE_STR_5GU;
            break;
        case RADIO_TYPE_6G:
            return (char *)RADIO_TYPE_STR_6G;
            break;
        default:
            break;
    }
    return (char *)"unknown";
}

/* --- copied verbatim from source/utils/wifi_util.c --- */
static char *to_mac_str(mac_address_t mac, mac_addr_str_t key)
{
    snprintf(key, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    return (char *)key;
}

static int convert_radio_index_to_freq_band(wifi_platform_property_t *wifi_prop, unsigned int radio_index,
    int *band)
{
    int index, num_vaps;
    wifi_interface_name_idex_map_t *if_prop;

    TOTAL_INTERFACES(num_vaps, wifi_prop);
    if_prop = wifi_prop->interface_map;

    for (index = 0; index < num_vaps; index++) {
        if (if_prop->rdk_radio_index == radio_index) {
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_2_4_G)) {
                *band = WIFI_FREQUENCY_2_4_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_5L_G)) {
                *band = WIFI_FREQUENCY_5L_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_5H_G)) {
                *band = WIFI_FREQUENCY_5H_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_5_G)) {
                *band = WIFI_FREQUENCY_5_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_6_G)) {
                *band = WIFI_FREQUENCY_6_BAND;
                return RETURN_OK;
            }
        }
        if_prop++;
    }

    return RETURN_ERR;
}

/* --- copied verbatim from source/apps/sm/sm_utils.c --- */
typedef struct { wifi_freq_bands_t freq_band; radio_type_t radio_type; } band_to_dpp_radio_t;
static const band_to_dpp_radio_t freq_band_to_radio_type_mapping[] = {
    {WIFI_FREQUENCY_2_4_BAND, RADIO_TYPE_2G},
    {WIFI_FREQUENCY_5_BAND,   RADIO_TYPE_5G},
    {WIFI_FREQUENCY_5L_BAND,  RADIO_TYPE_5GL},
    {WIFI_FREQUENCY_5H_BAND,  RADIO_TYPE_5GU},
    {WIFI_FREQUENCY_6_BAND,   RADIO_TYPE_6G},
};

static radio_type_t freq_band_to_dpp_radio_type(wifi_freq_bands_t freq_band)
{
    for (size_t i = 0; i < ARRAY_SIZE(freq_band_to_radio_type_mapping); i++) {
        if (freq_band == freq_band_to_radio_type_mapping[i].freq_band) {
            return freq_band_to_radio_type_mapping[i].radio_type;
        }
    }
    wifi_util_error_print(WIFI_SM, "%s:%d failed to convert freq_band=%d\n",__func__, __LINE__, freq_band);
    return RADIO_TYPE_NONE;
}

static radio_type_t radio_index_to_dpp_radio_type(unsigned int radio_index)
{
    wifi_freq_bands_t freq_band;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    /* ---------- start fix 3: NULL wifi manager (no band mapping: radio type NONE, like an invalid radio_index) ---------- */
    if (wifi_mgr == NULL) {
        return RADIO_TYPE_NONE;
    }
    /* ---------- end fix 3 */
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;

    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_SM, "%s:%d invalid radio_index=%d\n", __func__, __LINE__, radio_index);
        return RADIO_TYPE_NONE;
    }

    if (convert_radio_index_to_freq_band(wifi_prop, radio_index, (int*)&freq_band)) {
        wifi_util_error_print(WIFI_SM, "%s:%d failed to convert radio_index=%d to freq_band\n", __func__, __LINE__, radio_index);
        return RADIO_TYPE_NONE;
    }

    return freq_band_to_dpp_radio_type(freq_band);
}

static char* radio_index_to_radio_type_str(unsigned int radio_index)
{
    radio_type_t radio_type;

    radio_type = radio_index_to_dpp_radio_type(radio_index);

    return radio_get_name_from_type(radio_type);
}

/* --- copied verbatim from source/apps/sm/sm_client_cache.c --- */
static int client_hal_to_sample(unsigned int radio_index, ssid_t ssid, if_name_t ifname,
                                wifi_associated_dev3_t *dev3, sm_client_conn_t *conn_info,
                                dpp_client_record_t *result)
{
    CHECK_NULL(result);
    CHECK_NULL(dev3);
    CHECK_NULL(conn_info);
    /* ---------- start fix 1: NULL ssid / ifname ---------- */
    CHECK_NULL(ssid);
    CHECK_NULL(ifname);
    /* ---------- end fix 1 */

    result->info.type = radio_index_to_dpp_radio_type(radio_index);

    memcpy(result->info.mac, dev3->cli_MACAddress, sizeof(result->info.mac));
    /* ---------- start fix 2: ssid_t is char[32] and a full 32-character SSID has no terminator: copy at most sizeof(ssid_t) bytes ---------- */
    strncpy(result->info.essid, ssid, sizeof(ssid_t));
    result->info.essid[sizeof(ssid_t)] = '\0';
    /* ---------- end fix 2 */
    strncpy(result->info.ifname, ifname, sizeof(result->info.ifname) - 1);

    result->stats.bytes_tx   = (uint64_t)dev3->cli_BytesSent;
    result->stats.frames_tx  = (uint64_t)dev3->cli_TxFrames;
    result->stats.retries_tx = (uint64_t)dev3->cli_RetransCount;
    result->stats.errors_tx  = (uint64_t)dev3->cli_ErrorsSent;

    result->stats.bytes_rx   = (uint64_t)dev3->cli_BytesReceived;
    result->stats.frames_rx  = (uint64_t)dev3->cli_PacketsReceived;
    result->stats.retries_rx = (uint64_t)dev3->cli_RxRetries;
    result->stats.errors_rx  = (uint64_t)dev3->cli_RxErrors;

    result->stats.rate_tx    = (double)dev3->cli_LastDataDownlinkRate;
    result->stats.rate_rx    = (double)dev3->cli_LastDataUplinkRate;

    result->stats.rssi = dev3->cli_SNR;

    result->is_connected   = dev3->cli_Active;
    result->connected      = dev3->cli_Associations;
    result->disconnected   = dev3->cli_Disassociations;
    result->connect_ts     = conn_info->connect_ts;
    result->disconnect_ts  = conn_info->disconnect_ts;
    result->duration_ms    = conn_info->duration_ms;

    mac_addr_str_t mac_str = {0};
    to_mac_str(dev3->cli_MACAddress, mac_str);
    wifi_util_dbg_print(WIFI_SM, "%s:%d: Fetched client %s sample on %s ifname %.*s SSID %.*s\n", __func__, __LINE__, mac_str, radio_index_to_radio_type_str(radio_index), (int)sizeof(if_name_t), ifname, (int)sizeof(ssid_t), ssid); /* fix 2b: bounded %s */

    return RETURN_OK;
}


/* --- copied verbatim from source/utils/collection.c --- */
static queue_t *queue_create(void)
{
    queue_t *q;

    q = (queue_t *)malloc(sizeof(queue_t));
    if (q == NULL) {
        return NULL;
    }
    memset(q, 0, sizeof(queue_t));
    return q;
}

static int8_t queue_push(queue_t *q, void *data)
{
    element_t *e, *tmp;
    e = (element_t *)malloc(sizeof(element_t));
    if (e == NULL) {
        return -1;
    }
    memset(e, 0, sizeof(element_t));
    e->data = data;
    if (q->head == NULL) {
        q->head = e;
    } else {
        tmp = q->head;
        q->head = e;
        e->next = tmp;
    }
    q->count++;
    return 0;
}

static uint32_t queue_count(queue_t *q)
{
    if (q == NULL) {
        return 0;
    } else {
        return q->count;
    }
}

static void queue_destroy(queue_t *q)
{
    element_t    *e, *tmp;
    e = q->head;
    while (e != NULL) {
        tmp = e->next;
        if (e->data != NULL) {
            free(e->data);
        }
        free(e);
        e = tmp;
    }
    free(q);
}

static int8_t hash_map_put(hash_map_t *map, char *key, void *data)
{
    hash_element_t *e;

    if (map == NULL || map->queue == NULL || key == NULL) {
        return -1;
    }

    map->itr = NULL;
    e = (hash_element_t *)malloc(sizeof(hash_element_t));
    if (e == NULL) {
        /* ---------- start fix 2: take ownership of key and data on this failure path too (the queue_push failure path below already frees them) ---------- */
        free(key);
        free(data);
        /* ---------- end fix 2 */
        return -1;
    }
    memset(e, 0, sizeof(hash_element_t));
    e->key = key;
    e->data = data;

    if (queue_push(map->queue, e) < 0) {
        free(key);
        key = NULL;
        if (e->data != NULL) {
            free(e->data);
            e->data = NULL;
        }
        free(e);
        return -1;
    }
    return 0;
}

static void *hash_map_get(hash_map_t *map, const char *key)
{
    hash_element_t *he;
    element_t *e;

    if (map == NULL || map->queue == NULL) {
        return NULL;
    }
    e = map->queue->head;
    if (e == NULL) {
        return NULL;
    }
    while (e != NULL) {
        if (e->data != NULL) {
            he = (hash_element_t *)e->data;
            if (he != NULL && he->key != NULL &&
                (strncmp(he->key, key, HASH_MAP_MAX_KEY_SIZE) == 0)) {
                return he->data;
            }
        }
        e = e->next;
    }

    return NULL;
}

static uint32_t hash_map_count(hash_map_t *map)
{
    return queue_count(map->queue);
}

static hash_map_t *hash_map_create(void)
{
    hash_map_t    *map;
    map = (hash_map_t *)malloc(sizeof(hash_map_t));
    if (map == NULL) {
        return NULL;
    }

    memset(map, 0, sizeof(hash_map_t));
    map->queue = queue_create();
    if (map->queue == NULL) {
        free(map);
        return NULL;
    }
    return map;
}

static void hash_map_cleanup(hash_map_t *map)
{
    hash_element_t *he;
    element_t    *e, *tmp;

    if (map == NULL || map->queue == NULL || map->queue->head == NULL) {
        return;
    }
    e = map->queue->head;
    while (e != NULL) {
        tmp = e->next;
        he = (hash_element_t *) e->data;
        if(he != NULL) {
            if (he->data != NULL) {
                free(he->data);
            }
            if (he->key != NULL) {
                free(he->key);
            }
            free(he);
        }
        free(e);
        e = tmp;
    }
    map->queue->head = NULL;
    map->queue->count = 0;
    return;
}

static void hash_map_destroy(hash_map_t *map)
{
    if (map != NULL) {
        hash_map_cleanup(map);
        queue_destroy(map->queue);
        free(map);
    }
}

/* --- copied verbatim from source/apps/sm/sm_client_cache.c --- */
static int client_id_get(const mac_address_t mac, const unsigned int vap_index, sm_client_id_t id)
{
    memset(id, 0, sizeof(sm_client_id_t));
    snprintf(id, sizeof(sm_client_id_t), "%02x%02x%02x%02x%02x%02x_%08x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], vap_index);
    return RETURN_OK;
}


static inline sm_client_t* client_alloc(sm_client_cache_t *cache, sm_client_id_t client_id)
{
    if (!cache || !cache->clients) {
        return NULL;
    }

    sm_client_t *client = (sm_client_t *)calloc(1, sizeof(sm_client_t));
    if (client) {
        memcpy(client->id, client_id, sizeof(sm_client_id_t));
        ds_dlist_init(&client->samples, dpp_client_record_t, node);
        /* ---------- start fix 1: check strdup and hash_map_put (the client belongs to the map only if the put succeeded) ---------- */
        char *key = strdup(client_id);
        if (key == NULL) {
            free(client);
            return NULL;
        }
        if (hash_map_put(cache->clients, key, client) != 0) {
            /* hash_map_put has freed key and client on failure (fix 2) */
            return NULL;
        }
        /* ---------- end fix 1 */
    }
    return client;
}


static inline sm_client_t* client_get_or_alloc(sm_client_cache_t *cache, sm_client_id_t client_id)
{
    if (!cache || !cache->clients) {
        return NULL;
    }

    sm_client_t *client = (sm_client_t *)hash_map_get(cache->clients, client_id);
    if (!client) {
        wifi_util_dbg_print(WIFI_SM, "%s:%d: creating new client %.*s\n", __func__, __LINE__,
                            sizeof(sm_client_id_t), client_id);
        client = client_alloc(cache, client_id);
    }
    return client;
}


static int client_sample_add(sm_client_cache_t *cache,
                             unsigned int radio_index, unsigned int vap_index, ssid_t ssid, if_name_t ifname,
                             wifi_associated_dev3_t *dev3, sm_client_conn_t *conn_info)
{
    CHECK_NULL(cache);
    CHECK_NULL(dev3);
    CHECK_NULL(conn_info);

    int rc = RETURN_ERR;
    dpp_client_record_t *sample = NULL;
    sm_client_t *client = NULL;
    sm_client_id_t client_id = {0};

    if (RETURN_OK != client_id_get(dev3->cli_MACAddress, vap_index, client_id)) {
        wifi_util_error_print(WIFI_SM, "%s:%d: cannot get client_id \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    sample = dpp_client_record_alloc();
    if (!sample) {
        wifi_util_error_print(WIFI_SM, "%s:%d: failed to alloc new record for cache\n", __func__, __LINE__);
        goto exit_err;
    }

    rc = client_hal_to_sample(radio_index, ssid, ifname, dev3, conn_info, sample);
    if (rc != RETURN_OK) {
        wifi_util_error_print(WIFI_SM, "%s:%d: failed to convert hal to sample\n", __func__, __LINE__);
        goto exit_err;
    }

    client = client_get_or_alloc(cache, client_id);
    if (!client) {
        wifi_util_error_print(WIFI_SM, "%s:%d: failed to get client\n", __func__, __LINE__);
        goto exit_err;
    }

    ds_dlist_insert_tail(&client->samples, sample);
    client->is_updated = true;

    return RETURN_OK;
exit_err:
    dpp_client_record_free(sample);
    return RETURN_ERR;
}

/* ---- runner access ---- */
extern "C" int mca_call(sm_client_cache_t *cache, unsigned radio, unsigned vap, char *ssid, char *ifname, wifi_associated_dev3_t *dev3, sm_client_conn_t *conn)
{ return client_sample_add(cache, radio, vap, ssid, ifname, dev3, conn); }
extern "C" void mca_set_fail(int at, int sample) { mca_alloc_n = 0; mca_fail_at = at; mca_fail_sample = sample; }
extern "C" hash_map_t *mca_map_create(void) { return hash_map_create(); }
extern "C" void *mca_map_get(hash_map_t *m, const char *key) { return hash_map_get(m, key); }
extern "C" unsigned mca_map_count(hash_map_t *m) { return m ? hash_map_count(m) : 0; }
extern "C" void mca_samples_count(sm_client_t *c, int *n, dpp_client_record_t **tail)
{
    *n = 0; *tail = NULL;
    for (void *p = c->samples.a; p; p = ((ds_dlist_t *)((char *)p + c->samples.n))->a) { (*n)++; *tail = (dpp_client_record_t *)p; }
}
/* free everything the cache holds (samples, clients, keys); report what is still allocated afterwards = leaked */
extern "C" void mca_cleanup(sm_client_cache_t *cache, int *leaked_blocks, int *leaked_samples)
{
    mca_fail_at = 0;
    if (cache && cache->clients && cache->clients->queue) {
        for (element_t *e = cache->clients->queue->head; e; e = e->next) {
            hash_element_t *he = (hash_element_t *)e->data;
            sm_client_t *c = he ? (sm_client_t *)he->data : NULL;
            if (c) { void *p = c->samples.a; while (p) { void *nx = ((ds_dlist_t *)((char *)p + c->samples.n))->a; dpp_client_record_free((dpp_client_record_t *)p); p = nx; } }
        }
        hash_map_destroy(cache->clients); cache->clients = NULL;
    }
    *leaked_blocks = mca_nlive; *leaked_samples = mca_samples_live;
    for (int i = 0; i < mca_nlive; i++) (free)(mca_live[i]);
    mca_nlive = 0; mca_samples_live = 0;
}
