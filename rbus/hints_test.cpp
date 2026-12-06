/*
 * TEST RUNNER: hints_test
 *
 * test_hints() copies buf into a runner-owned slab and POISONS the slab tail beyond the string's NUL, and places the color / bold outputs in a
 * runner-owned struct whose guard bytes before and after them are POISONED, calls the handler and unpoisons everything.  So an over-read of buf or a
 * write outside *color / *bold is reported by ASan.  The handler's own line / cpy / tokens[4] are heap / stack objects guarded by ASan's
 * instrumentation.  run_all_tests compares the returned hint, color and bold with the CORRECT behaviour in the construct file.  Rows with last = 1
 * break the original: they run LAST and UNFORKED so a plain `make` shows the ASan abort (set HINTS_ONLY=<name> to run a single case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define SLAB_SZ 1024
#define PAD     64
#define GUARD   16

static char slab[SLAB_SZ + PAD];
static char slab_copy[SLAB_SZ];
static struct { char pre[GUARD]; int color; int bold; char post[GUARD]; } out;
static char *ret;
static char why[300];

static void poison(int on)
{
	void (*fn)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;

	fn(out.pre, GUARD);
	fn(out.post, GUARD);
}

/* poison, call, unpoison */
static void test_hints(const hnt_case_t *t)
{
	size_t len = t->buf_null ? 0 : strlen(t->buf);
	const char *arg = NULL;

	out.color = -1;
	out.bold = -1;
	if (!t->buf_null) {
		memset(slab, 0x5A, sizeof(slab));
		memcpy(slab, t->buf, len + 1);
		memcpy(slab_copy, slab, len + 1);
		__asan_poison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
		arg = slab;
	}
	poison(1);
	ret = hints(arg, t->color_null ? NULL : &out.color, t->bold_null ? NULL : &out.bold);
	poison(0);
	if (!t->buf_null)
		__asan_unpoison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
}

static int check(const hnt_case_t *t)
{
	if (strcmp(slab, slab_copy) != 0) { snprintf(why, sizeof(why), "handler modified buf"); return 0; }
	if (t->want == NULL) {
		if (ret != NULL) { snprintf(why, sizeof(why), "returned hint \"%.60s\", expected none", ret); return 0; }
		if (out.color != -1 || out.bold != -1) { snprintf(why, sizeof(why), "color/bold set (%d/%d) without a hint", out.color, out.bold); return 0; }
		return 1;
	}
	if (ret == NULL) { snprintf(why, sizeof(why), "no hint, expected \"%.60s\"", t->want); return 0; }
	if (strcmp(ret, t->want) != 0) { snprintf(why, sizeof(why), "hint \"%.60s\", expected \"%.60s\"", ret, t->want); return 0; }
	if (!t->color_null && out.color != 35) { snprintf(why, sizeof(why), "color %d, expected 35", out.color); return 0; }
	if (!t->bold_null && out.bold != 0) { snprintf(why, sizeof(why), "bold %d, expected 0", out.bold); return 0; }
	return 1;
}

extern "C" void run_all_tests_hints(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("HINTS_ONLY");

	for (int last = 0; last < 2; last++)
		for (int i = 0; hints_suite[i].test_name != NULL; i++) {
			hnt_case_t *test = &hints_suite[i];

			if (test->last != last) continue;
			if (only && strcmp(only, test->test_name) != 0) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			test_hints(test);

			int ok = check(test);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\nhints: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
