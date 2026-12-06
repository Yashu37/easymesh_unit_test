/*
 * TEST RUNNER: rbusValue_ToString_test
 *
 * test_rvts() builds the value with the public rbus API (rbusValue_Init and the rbusValue_Set functions), and for a caller buffer (buf_mode 1) uses a runner-owned slot filled
 * with a canary byte whose tail from slot[buflen] on is POISONED (__asan_poison_memory_region), calls the handler and unpoisons it.  So any write at or
 * past buflen (the RBUS_BYTES sprintf loop) is reported by ASan as use-after-poison.  With buf == NULL the handler's own rt_calloc block is guarded by
 * ASan's heap redzones.  run_all_tests compares the text with the CORRECT behaviour of the construct file (want cut to buflen-1 characters for a
 * caller buffer; buflen 0 leaves the slot untouched).  Rows with last = 1 break the original: they run LAST and UNFORKED so a plain `make` shows the
 * ASan abort (set RVTS_ONLY=<name> to run a single case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define SLOT_SZ 4096
#define CANARY  0x7E

static char slot[SLOT_SZ + 64];
static char *ret;
static char why[400];

/* build the value */
static rbusValue_t make_value(const rvts_case_t *t)
{
	rbusValue_t v = rbusValue_Init(NULL);

	switch (t->type) {
	case RBUS_BOOLEAN:  rbusValue_SetBoolean(v, t->iv != 0); break;
	case RBUS_CHAR:     rbusValue_SetChar(v, (char)t->iv); break;
	case RBUS_BYTE:     rbusValue_SetByte(v, (unsigned char)t->iv); break;
	case RBUS_INT8:     rbusValue_SetInt8(v, (int8_t)t->iv); break;
	case RBUS_UINT8:    rbusValue_SetUInt8(v, (uint8_t)t->iv); break;
	case RBUS_INT16:    rbusValue_SetInt16(v, (int16_t)t->iv); break;
	case RBUS_UINT16:   rbusValue_SetUInt16(v, (uint16_t)t->iv); break;
	case RBUS_INT32:    rbusValue_SetInt32(v, (int32_t)t->iv); break;
	case RBUS_UINT32:   rbusValue_SetUInt32(v, (uint32_t)t->iv); break;
	case RBUS_INT64:    rbusValue_SetInt64(v, (int64_t)t->iv); break;
	case RBUS_UINT64:   rbusValue_SetUInt64(v, (uint64_t)t->iv); break;
	case RBUS_SINGLE:   rbusValue_SetSingle(v, (float)t->dv); break;
	case RBUS_DOUBLE:   rbusValue_SetDouble(v, t->dv); break;
	case RBUS_STRING:   rbusValue_SetString(v, t->sv); break;
	case RBUS_BYTES:    rbusValue_SetBytes(v, t->bv, t->blen); break;
	case RBUS_DATETIME: {
		rbusDateTime_t tv;
		memset(&tv, 0, sizeof(tv));
		tv.m_time.tm_year = t->dt[0]; tv.m_time.tm_mon = t->dt[1]; tv.m_time.tm_mday = t->dt[2];
		tv.m_time.tm_hour = t->dt[3]; tv.m_time.tm_min = t->dt[4]; tv.m_time.tm_sec = t->dt[5];
		tv.m_tz.m_tzhour = t->dt[6]; tv.m_tz.m_tzmin = t->dt[7]; tv.m_tz.m_isWest = t->dt[8] != 0;
		rbusValue_SetTime(v, &tv);
		break;
	}
	default: break; /* RBUS_NONE: left as initialised */
	}
	return v;
}

/* poison, call, unpoison */
static void test_rvts(const rvts_case_t *t, rbusValue_t v)
{
	if (t->buf_mode == 0) {
		ret = harness_rbusValue_ToString(v, NULL, 0);
		return;
	}
	memset(slot, CANARY, sizeof(slot));
	__asan_poison_memory_region(&slot[t->buflen], sizeof(slot) - t->buflen);
	ret = harness_rbusValue_ToString(v, slot, t->buflen);
	__asan_unpoison_memory_region(&slot[t->buflen], sizeof(slot) - t->buflen);
}

static int check(const rvts_case_t *t)
{
	if (t->want == NULL) {
		if (ret != NULL) { snprintf(why, sizeof(why), "returned \"%.60s\", expected NULL", ret); return 0; }
		return 1;
	}
	if (ret == NULL) { snprintf(why, sizeof(why), "returned NULL, expected \"%.60s\"", t->want); return 0; }
	if (t->buf_mode == 0) {
		if (strcmp(ret, t->want) != 0) { snprintf(why, sizeof(why), "got \"%.60s\", expected \"%.60s\"", ret, t->want); return 0; }
		return 1;
	}
	if (ret != slot) { snprintf(why, sizeof(why), "did not return the caller's buffer"); return 0; }
	if (t->buflen == 0) {
		if ((unsigned char)slot[0] != CANARY) { snprintf(why, sizeof(why), "wrote into a 0 byte buffer"); return 0; }
		return 1;
	}
	size_t keep = strlen(t->want);
	if (keep > t->buflen - 1) keep = t->buflen - 1;
	if (memchr(slot, 0, t->buflen) == NULL) { snprintf(why, sizeof(why), "result not NUL terminated within buflen %zu", t->buflen); return 0; }
	if (strlen(slot) != keep || strncmp(slot, t->want, keep) != 0) {
		snprintf(why, sizeof(why), "got \"%.60s\", expected first %zu chars of \"%.60s\"", slot, keep, t->want);
		return 0;
	}
	return 1;
}

extern "C" void run_all_tests_rvts(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("RVTS_ONLY");

	for (int last = 0; last < 2; last++)
		for (int i = 0; rvts_suite[i].test_name != NULL; i++) {
			rvts_case_t *test = &rvts_suite[i];

			if (test->last != last) continue;
			if (only && strcmp(only, test->test_name) != 0) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			rbusValue_t v = make_value(test);
			test_rvts(test, v);

			int ok = check(test);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			if (test->buf_mode == 0) free(ret);
			rbusValue_Release(v);
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\nrbusValue_ToString: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
