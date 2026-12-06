/*
 * TEST RUNNER: validate_and_execute_open_n_close_direct_cmd_test
 *
 * test_vdc() builds argv as the CLI would: a heap array of exactly argc pointers (ASan redzones right after the last entry), and the argument
 * strings copied into a runner-owned slab with 16 POISONED bytes BEFORE and AFTER every string and the whole tail of the slab POISONED
 * (__asan_poison_memory_region), so a read of the byte before argv[2] (strlen - 1 on an empty string) or past its NUL is reported by ASan as
 * use-after-poison.  Calls the handler (stdout captured to a temp file, rbus_openDirect / rbus_closeDirect are stubs, rtHashMap is the real
 * one) and unpoisons.  run_all_tests compares the printed text, the library calls and gDirectHandlesHash with the CORRECT behaviour described in
 * the construct file.  Rows with last = 1 break the original: they run LAST and UNFORKED so a plain `make` shows the ASan abort (set VDC_ONLY=<name>
 * to run a single case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

extern "C" {
#include "rtHashMap.h"
}
extern rtHashMap gDirectHandlesHash;

#define GAP 16
#define MAXCAP 8192

static char cap[MAXCAP];
static char want[MAXCAP];
static char why[300];

static char  *slab;
static size_t slab_sz;
static char **argv_;

static char *add_str(size_t *off, const char *s)
{
	size_t len = strlen(s);
	char *p;

	*off = (*off + 15) & ~(size_t)15;                         /* 16 byte aligned: the poison before the string is exact */
	__asan_poison_memory_region(slab + *off, GAP);           /* GAP bytes BEFORE the string */
	*off += GAP;
	p = slab + *off;
	memcpy(p, s, len + 1);
	__asan_unpoison_memory_region(p, len + 1);
	*off += len + 1;
	return p;
}

/* poison, call, unpoison */
static void test_vdc(const vdc_case_t *t)
{
	size_t nlen = t->name ? strlen(t->name) : 0, off = 0;
	char tmpl[] = "/tmp/vdc_capture_XXXXXX";
	int fd = mkstemp(tmpl), saved;
	ssize_t n;
	int na = t->argc > 3 ? t->argc - 3 : 0;

	if (!gDirectHandlesHash) rtHashMap_Create(&gDirectHandlesHash);
	if (t->name) rtHashMap_Remove(gDirectHandlesHash, t->name);
	if (t->in_hash && t->name) rtHashMap_Set(gDirectHandlesHash, t->name, (void *)0x2);

	slab_sz = 64 + (nlen + 1 + 2 * GAP + 16) + (size_t)(na + 2) * (32 + 2 * GAP + 16) + 64;
	slab = (char *)malloc(slab_sz);
	memset(slab, 0x5A, slab_sz);
	argv_ = (char **)malloc(sizeof(char *) * t->argc);          /* exactly argc entries */
	argv_[0] = add_str(&off, "rbuscli");
	if (t->argc > 1) argv_[1] = add_str(&off, t->is_open ? "opend" : "closed");
	if (t->argc > 2) argv_[2] = t->name ? add_str(&off, t->name) : NULL;
	for (int i = 3; i < t->argc; i++) argv_[i] = add_str(&off, "extra");
	__asan_poison_memory_region(slab + off, slab_sz - off);      /* the tail of the slab */

	vdc_open_ok = t->open_ok; vdc_open_rc = t->lib_rc; vdc_close_rc = t->lib_rc; vdc_open_calls = 0; vdc_close_calls = 0;

	fflush(stdout);
	saved = dup(1);
	dup2(fd, 1);
	validate_and_execute_open_n_close_direct_cmd(t->argc, argv_, t->is_open != 0);
	fflush(stdout);
	dup2(saved, 1);
	close(saved);

	__asan_unpoison_memory_region(slab, slab_sz);
	lseek(fd, 0, SEEK_SET);
	n = read(fd, cap, sizeof(cap) - 1);
	cap[n < 0 ? 0 : n] = 0;
	close(fd);
	unlink(tmpl);
}

#define INVALID "Invalid arguments. Please see the help\r\n"

static int check(const vdc_case_t *t)
{
	int nparams = t->argc - 2;
	int in_hash_after = t->name ? rtHashMap_Contains(gDirectHandlesHash, t->name) : 0;
	int invalid, exp_in_hash = t->in_hash, exp_open = 0, exp_close = 0;

	want[0] = 0;
	if (nparams != 1) {
		snprintf(want, sizeof(want), INVALID);
	} else if (!t->open_ok) {
		/* nothing */
	} else {
		invalid = (!t->name || !*t->name || t->name[strlen(t->name) - 1] == '.' || strchr(t->name, '*'));
		if (invalid) {
			snprintf(want, sizeof(want), INVALID);
		} else if (t->is_open) {
			exp_open = 1;
			if (t->lib_rc) snprintf(want, sizeof(want), "Failed to open direct connection to %s\r\n", t->name);
			else exp_in_hash = 1;
		} else if (t->in_hash) {
			exp_close = 1;
			if (t->lib_rc) snprintf(want, sizeof(want), "Failed to close direct connection to %s\r\n", t->name);
			else exp_in_hash = 0;
		} else {
			snprintf(want, sizeof(want), "Failed to find direct connection to %s\r\n", t->name);
		}
	}
	if (strcmp(cap, want) != 0) { snprintf(why, sizeof(why), "printed \"%.60s\", expected \"%.60s\"", cap, want); return 0; }
	if (vdc_open_calls != exp_open) { snprintf(why, sizeof(why), "rbus_openDirect called %d times, expected %d", vdc_open_calls, exp_open); return 0; }
	if (vdc_close_calls != exp_close) { snprintf(why, sizeof(why), "rbus_closeDirect called %d times, expected %d", vdc_close_calls, exp_close); return 0; }
	if (t->name && (in_hash_after != 0) != (exp_in_hash != 0)) {
		snprintf(why, sizeof(why), "hash holds the name = %d, expected %d", in_hash_after, exp_in_hash); return 0;
	}
	return 1;
}

extern "C" void run_all_tests_validate_and_execute_open_n_close_direct_cmd(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("VDC_ONLY");

	for (int last = 0; last < 2; last++)
		for (int i = 0; validate_and_execute_open_n_close_direct_cmd_suite[i].test_name != NULL; i++) {
			vdc_case_t *test = &validate_and_execute_open_n_close_direct_cmd_suite[i];

			if (test->last != last) continue;
			if (only && strcmp(only, test->test_name) != 0) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			test_vdc(test);

			int ok = check(test);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			if (test->name) rtHashMap_Remove(gDirectHandlesHash, test->name);
			free(argv_); free(slab);
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\nvalidate_and_execute_open_n_close_direct_cmd: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
