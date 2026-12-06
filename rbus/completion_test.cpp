/*
 * TEST RUNNER: completion_test
 *
 * test_completion() copies buf into a runner-owned slab and POISONS the slab tail beyond the string's NUL, and POISONS the runner-owned slot that
 * receives the completion line beyond len(buf) + 32 (the room the handler allocates for the line), calls the handler and unpoisons both.  So an
 * over-read of buf, or a completed line longer than the documented len + 32, is reported by ASan.  The handler's own line / cpy / tokens[3] are
 * heap / stack objects guarded by ASan's instrumentation.  run_all_tests compares the number of completions and the completed line with the
 * CORRECT behaviour in the construct file.  Rows with last = 1 break the original: they run LAST and UNFORKED so a plain `make` shows the ASan abort.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define SLAB_SZ  1024
#define SLOT_SZ  4096
#define PAD      64

static char slab[SLAB_SZ + PAD];
static char slab_copy[SLAB_SZ];
static char cmp_slot[SLOT_SZ];
static char why[400];

/* the handler's linenoiseAddCompletion() lands here: write the line into the runner-owned slot (an over-long line hits the poison) */
extern "C" void cmp_capture(const char *line)
{
	memcpy(cmp_slot, line, strlen(line) + 1);
}

/* poison, call, unpoison */
static void test_completion(const cmp_case_t *t, linenoiseCompletions *lc)
{
	size_t len = t->buf_null ? 0 : strlen(t->buf);
	const char *arg = NULL;
	size_t room = len + 32;

	memset(cmp_slot, 0, sizeof(cmp_slot));
	if (!t->buf_null) {
		memset(slab, 0x5A, sizeof(slab));
		memcpy(slab, t->buf, len + 1);
		memcpy(slab_copy, slab, len + 1);
		__asan_poison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
		arg = slab;
	}
	__asan_poison_memory_region(&cmp_slot[room], SLOT_SZ - room);
	completion(arg, lc);
	__asan_unpoison_memory_region(&cmp_slot[room], SLOT_SZ - room);
	if (!t->buf_null)
		__asan_unpoison_memory_region(&slab[len + 1], SLAB_SZ + PAD - (len + 1));
}

static int check(const cmp_case_t *t, const linenoiseCompletions *lc)
{
	if (strcmp(slab, slab_copy) != 0) { snprintf(why, sizeof(why), "handler modified buf"); return 0; }
	if (t->want == NULL) {
		if (lc->len != 0) { snprintf(why, sizeof(why), "offered \"%.60s\", expected no completion", cmp_slot); return 0; }
		return 1;
	}
	if (lc->len != 1) { snprintf(why, sizeof(why), "no completion, expected \"%.60s\"", t->want); return 0; }
	if (strcmp(cmp_slot, t->want) != 0) { snprintf(why, sizeof(why), "offered \"%.60s\", expected \"%.60s\"", cmp_slot, t->want); return 0; }
	return 1;
}

extern "C" void run_all_tests_completion(void)
{
	int pass = 0, fail = 0;

	for (int last = 0; last < 2; last++)
		for (int i = 0; completion_suite[i].test_name != NULL; i++) {
			cmp_case_t *test = &completion_suite[i];
			linenoiseCompletions lc = { 0, NULL };

			if (test->last != last) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			test_completion(test, &lc);

			int ok = check(test, &lc);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\ncompletion: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
