/*
 * TEST RUNNER: set_filter_value_test
 *
 * test_set_filter_value() copies arg into a runner-owned slab, POISONS the slab tail beyond the string's NUL, calls the handler and unpoisons,
 * so any read of arg past its terminator is reported by ASan.  The slab bytes are compared before/after (the handler must not write to arg).
 * The stack array sval[10] inside the handler is guarded by ASan's own instrumentation.  run_all_tests compares the resulting rbusValue (type and
 * content) with the reference model of the CORRECT behaviour described in the construct file.  Rows with last = 1 break the original: they run LAST
 * and UNFORKED so a plain `make` shows the ASan abort.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define SLAB_SZ 1024
#define PAD     64

static char slab[SLAB_SZ + PAD];
static char slab_copy[SLAB_SZ];
static char why[300];

/* poison, call, unpoison */
static void test_set_filter_value(const sfv_case_t *t, rbusValue_t value)
{
	size_t len = t->arg_null ? 0 : strlen(t->arg);
	const char *arg = t->arg_null ? NULL : slab;

	if (!t->arg_null) {
		memset(slab, 0x5A, sizeof(slab));
		memcpy(slab, t->arg, len + 1);
		memcpy(slab_copy, slab, len + 1);
		__asan_poison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
	}
	set_filter_value(arg, t->value_null ? NULL : value);
	if (!t->arg_null)
		__asan_unpoison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
}

/* reference model of the correct guess for a whole-string argument; returns 'I','F','B' or 'S' */
static char model(const char *a, long long *i, double *f, int *b)
{
	char *end;
	errno = 0;
	long long v = strtoll(a, &end, 10);
	if (end != a && errno == 0 && v >= -2147483648LL && v <= 2147483647LL) {
		while (*end == ' ' || *end == '\n' || *end == '\t') end++;
		if (!*end) { *i = v; return 'I'; }
	}
	errno = 0;
	double d = strtod(a, &end);
	if (end != a) {
		while (*end == ' ' || *end == '\n' || *end == '\t') end++;
		if (!*end) { *f = (float)d; return 'F'; }
	}
	char tok[16];
	int n = 0;
	const char *p = a;
	while (*p == ' ' || *p == '\n' || *p == '\t') p++;
	while (*p && *p != ' ' && *p != '\n' && *p != '\t' && n < 15) tok[n++] = *p++;
	tok[n] = 0;
	while (*p == ' ' || *p == '\n' || *p == '\t') p++;
	if (!*p) {
		if (!strcasecmp(tok, "true"))  { *b = 1; return 'B'; }
		if (!strcasecmp(tok, "false")) { *b = 0; return 'B'; }
	}
	return 'S';
}

static const char *tname(rbusValueType_t t)
{
	switch (t) {
	case RBUS_INT32: return "INT32"; case RBUS_SINGLE: return "SINGLE";
	case RBUS_BOOLEAN: return "BOOLEAN"; case RBUS_STRING: return "STRING";
	default: return "other";
	}
}

static int check(const sfv_case_t *t, rbusValue_t value)
{
	if (t->value_null) return 1; /* nothing to inspect, reaching here without a crash is the pass */
	if (t->arg_null) {   /* a NULL arg must be ignored: no crash and the value is left untouched */
		if (rbusValue_GetType(value) != RBUS_NONE) { snprintf(why, sizeof(why), "value was modified for a NULL arg (type %s)", tname(rbusValue_GetType(value))); return 0; }
		return 1;
	}
	if (strcmp(slab, slab_copy) != 0) { snprintf(why, sizeof(why), "handler modified arg"); return 0; }
	rbusValueType_t ty = rbusValue_GetType(value);
	switch (t->want_type) {
	case 'I':
		if (ty != RBUS_INT32 || rbusValue_GetInt32(value) != (int32_t)t->want_i) { snprintf(why, sizeof(why), "got %s, expected INT32 %lld", tname(ty), t->want_i); return 0; }
		return 1;
	case 'F':
		if (ty != RBUS_SINGLE || rbusValue_GetSingle(value) != (float)t->want_f) {
			if (ty == RBUS_INT32) snprintf(why, sizeof(why), "got INT32 %d, expected SINGLE %.1f (int32 overflow wrapped)", rbusValue_GetInt32(value), t->want_f);
			else snprintf(why, sizeof(why), "got %s, expected SINGLE %.1f", tname(ty), t->want_f);
			return 0;
		}
		return 1;
	case 'B':
		if (ty != RBUS_BOOLEAN || rbusValue_GetBoolean(value) != (t->want_b != 0)) { snprintf(why, sizeof(why), "got %s, expected BOOLEAN %d", tname(ty), t->want_b); return 0; }
		return 1;
	default:
		if (ty != RBUS_STRING || !rbusValue_GetString(value, NULL) || strcmp(rbusValue_GetString(value, NULL), t->arg) != 0) {
			if (ty == RBUS_BOOLEAN) snprintf(why, sizeof(why), "got BOOLEAN %d, expected STRING (text after the word ignored)", rbusValue_GetBoolean(value));
			else snprintf(why, sizeof(why), "got %s, expected STRING", tname(ty));
			return 0;
		}
		return 1;
	}
}

extern "C" void run_all_tests_set_filter_value(void)
{
	int pass = 0, fail = 0, model_bad = 0;

	for (int last = 0; last < 2; last++)
		for (int i = 0; set_filter_value_suite[i].test_name != NULL; i++) {
			sfv_case_t *test = &set_filter_value_suite[i];
			rbusValue_t value;

			if (test->last != last) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			/* the table's expected result must agree with the reference model, otherwise the case itself is wrong */
			if (!test->arg_null && !test->value_null) {
				long long mi = 0; double mf = 0; int mb = 0;
				if (model(test->arg, &mi, &mf, &mb) != test->want_type) { printf("!! construct row disagrees with the model: %s\n", test->test_name); model_bad++; }
			}

			rbusValue_Init(&value);
			test_set_filter_value(test, value);

			int ok = check(test, value);
			rbusValue_Release(value);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\nset_filter_value: %d cases, %d passed, %d failed (%d construct rows disagree with the model)\n", pass + fail, pass, fail, model_bad);
}
