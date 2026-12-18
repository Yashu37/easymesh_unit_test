/*
 * TEST RUNNER: validate_and_execute_get_cmd_test
 *
 * test_vgc() builds argv as the CLI would: a heap array of exactly argc pointers (ASan redzones right after the last entry), and the argument
 * strings copied into a runner-owned slab, every string 16 byte aligned with 16 POISONED bytes BEFORE and AFTER it and the whole tail of the slab
 * POISONED (__asan_poison_memory_region), so a read of the byte before a name (strlen - 1 on an empty string) or past its NUL is reported by ASan as
 * use-after-poison.  Calls the handler (stdout captured to a temp file; rbus_get / rbus_getExt are stubs that record what they received; rbusProperty
 * and rbusValue are the real ones) and unpoisons.  A write past the handler's own pInputParam[25] stack array is reported by ASan's stack redzone.
 * run_all_tests compares the printed text and the library calls with the CORRECT behaviour described in the construct file.  Rows with last = 1
 * break the original: they run LAST and UNFORKED so a plain `make` shows the ASan abort (set VGC_ONLY=<name> to run a single case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define GAP 16
#define MAXCAP 16384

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
static void test_vgc(const vgc_case_t *t)
{
	size_t elen = t->elem ? strlen(t->elem) : 0, off = 0;
	char tmpl[] = "/tmp/vgc_capture_XXXXXX";
	int fd = mkstemp(tmpl), saved;
	ssize_t n;

	slab_sz = 64 + (size_t)(t->argc + 2) * (elen + 1 + 2 * GAP + 16) + 64;
	slab = (char *)malloc(slab_sz);
	memset(slab, 0x5A, slab_sz);
	argv_ = (char **)malloc(sizeof(char *) * t->argc);          /* exactly argc entries */
	argv_[0] = add_str(&off, "rbuscli");
	if (t->argc > 1) argv_[1] = add_str(&off, t->cmd);
	for (int i = 2; i < t->argc; i++) argv_[i] = t->elem ? add_str(&off, t->elem) : NULL;
	if (t->bad_at) argv_[t->bad_at] = t->bad_str ? add_str(&off, t->bad_str) : NULL;   /* one bad name among several */
	__asan_poison_memory_region(slab + off, slab_sz - off);      /* the tail of the slab */

	vgc_open_ok = t->open_ok; vgc_get_rc = t->get_rc; vgc_getext_rc = t->getext_rc; vgc_getext_nvals = t->nvals;
	vgc_get_calls = 0; vgc_getext_calls = 0; vgc_getext_cnt = -12345; vgc_get_name = NULL;
	memset(vgc_getext_names, 0, sizeof(const char *) * 26);

	fflush(stdout);
	saved = dup(1);
	dup2(fd, 1);
	validate_and_execute_get_cmd(t->argc, argv_);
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

/* append the printed form of one value */
static int put_value(int o, int is_g, int idx, const char *name, int val)
{
	if (is_g) return o + snprintf(want + o, sizeof(want) - o, "%d\n", val);
	return o + snprintf(want + o, sizeof(want) - o, "Parameter %2d:\r\n              Name  : %s\r\n              Type  : int32\r\n              Value : %d\r\n",
	                    idx + 1, name, val);
}

static int check(const vgc_case_t *t)
{
	int nparams = t->argc - 2;
	int is_g = (t->argc > 1) && strcmp(t->cmd, "-g") == 0;
	int exp_get = 0, exp_getext = 0, o = 0;

	want[0] = 0;
	if (nparams < 1 || (is_g && nparams > 1)) {
		snprintf(want, sizeof(want), INVALID);
	} else if (!t->open_ok) {
		/* nothing */
	} else if (nparams > 25) {      /* more names than the array holds: at most 25 (or none) may be passed on */
		if (vgc_get_calls > 0 || vgc_getext_calls > 1 || (vgc_getext_calls == 1 && vgc_getext_cnt > 25)) {
			snprintf(why, sizeof(why), "library got count %d (> 25)", vgc_getext_cnt); return 0;
		}
		return 1;
	} else if (t->bad_at) {         /* any NULL / empty name among several: rejected, no library call */
		snprintf(want, sizeof(want), INVALID);
	} else if (nparams == 1 && (!t->elem || !*t->elem)) {
		snprintf(want, sizeof(want), INVALID);
	} else {
		int wild = (nparams == 1) && (t->elem[strlen(t->elem) - 1] == '.' || strchr(t->elem, '*'));

		if (wild && is_g) {
			/* nothing, no call */
		} else if (nparams == 1 && !wild) {
			exp_get = 1;
			if (t->get_rc) snprintf(want, sizeof(want), "Failed to get the data. Error : %d\r\n", t->get_rc);
			else o = put_value(0, is_g, 0, t->elem, 42);
		} else {
			exp_getext = 1;
			if (t->getext_rc == 0 && t->nvals > 0) {
				for (int i = 0; i < t->nvals; i++) {
					char nm[32];
					snprintf(nm, sizeof(nm), "Dev.N%d", i + 1);
					o = put_value(o, is_g, i, nm, 100 + i);
				}
			} else {
				snprintf(want, sizeof(want), "Failed to get the data. Error : %d\r\n", t->getext_rc);
			}
		}
	}
	(void)o;
	if (strcmp(cap, want) != 0) { snprintf(why, sizeof(why), "printed \"%.70s\", expected \"%.70s\"", cap, want); return 0; }
	if (vgc_get_calls != exp_get) { snprintf(why, sizeof(why), "rbus_get called %d times, expected %d", vgc_get_calls, exp_get); return 0; }
	if (vgc_getext_calls != exp_getext) { snprintf(why, sizeof(why), "rbus_getExt called %d times, expected %d", vgc_getext_calls, exp_getext); return 0; }
	if (exp_get && vgc_get_name != argv_[2]) { snprintf(why, sizeof(why), "rbus_get did not receive argv[2]"); return 0; }
	if (exp_getext) {
		if (vgc_getext_cnt != nparams) { snprintf(why, sizeof(why), "rbus_getExt got count %d, expected %d", vgc_getext_cnt, nparams); return 0; }
		for (int i = 0; i < nparams && i < 25; i++)
			if (vgc_getext_names[i] != argv_[2 + i]) { snprintf(why, sizeof(why), "name %d is not argv[%d]", i, 2 + i); return 0; }
	}
	return 1;
}

extern "C" void run_all_tests_validate_and_execute_get_cmd(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("VGC_ONLY");

	for (int last = 0; last < 2; last++)
		for (int i = 0; validate_and_execute_get_cmd_suite[i].test_name != NULL; i++) {
			vgc_case_t *test = &validate_and_execute_get_cmd_suite[i];

			if (test->last != last) continue;
			if (only && strcmp(only, test->test_name) != 0) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			test_vgc(test);

			int ok = check(test);
			if (ok) {
				printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
				pass++;
			} else {
				printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why);
				fail++;
			}
			free(argv_); free(slab);
			printf("------------------------------------------------------------------------------------------------------------------------------\n");
		}
	printf("\nvalidate_and_execute_get_cmd: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
