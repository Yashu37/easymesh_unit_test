/*
 * TEST RUNNER: execute_discover_component_cmd_test
 *
 * test_dcc() builds argv exactly as the CLI would: a heap array of exactly argc pointers (ASan redzones right after the last entry), and the
 * argument strings copied into a runner-owned slab with 16 POISONED bytes after every string and the whole tail of the slab POISONED
 * (__asan_poison_memory_region), calls the handler and unpoisons.  So a read past a string or past argv is reported by ASan, and a write past the
 * handler's own pElementNames[25] stack array is reported by ASan's stack redzone.  The library call rbus_discoverComponentName is a stub (see the
 * handler file) that records the count and the pointers it received; stdout is captured to a temp file.  run_all_tests compares them with the
 * CORRECT behaviour described in the construct file.  Rows with last = 1 break the original: they run LAST and UNFORKED so a plain `make` shows
 * the ASan abort (set DCC_ONLY=<name> to run a single case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

#define GAP 16
#define MAXCAP 4096

static char cap[MAXCAP];
static char want[MAXCAP];
static char why[300];

static char  *slab;
static size_t slab_sz;
static char **argv_;
static const char *first_elem;     /* address of argv[2] string for pointer comparison */

static char *add_str(size_t *off, const char *s)
{
	size_t len = strlen(s);
	char *p = slab + *off;

	memcpy(p, s, len + 1);
	__asan_poison_memory_region(p + len + 1, GAP);
	*off += len + 1 + GAP;
	return p;
}

/* poison, call, unpoison */
static void test_dcc(const dcc_case_t *t)
{
	int nel = t->argc - 2;
	size_t elen = strlen(t->elem), off = 0;
	char tmpl[] = "/tmp/dcc_capture_XXXXXX";
	int fd = mkstemp(tmpl), saved;
	ssize_t n;

	slab_sz = 64 + (nel > 0 ? (size_t)nel : 0) * (elen + 1 + GAP) + 64;
	slab = (char *)malloc(slab_sz);
	memset(slab, 0x5A, slab_sz);
	argv_ = (char **)malloc(sizeof(char *) * t->argc);          /* exactly argc entries */
	argv_[0] = add_str(&off, "rbuscli");
	if (t->argc > 1) argv_[1] = add_str(&off, "disccomponents");
	for (int i = 2; i < t->argc; i++) argv_[i] = add_str(&off, t->elem);
	__asan_poison_memory_region(slab + off, slab_sz - off);      /* the tail of the slab */

	stub_open_ok = t->open_ok; stub_rc = t->lib_rc; stub_ncomp = t->ncomp; stub_calls = 0; stub_cnt = -12345;
	memset(stub_elems, 0, sizeof(const char *) * 26);

	fflush(stdout);
	saved = dup(1);
	dup2(fd, 1);
	execute_discover_component_cmd(t->argc, argv_);
	fflush(stdout);
	dup2(saved, 1);
	close(saved);

	__asan_unpoison_memory_region(slab, slab_sz);
	lseek(fd, 0, SEEK_SET);
	n = read(fd, cap, sizeof(cap) - 1);
	cap[n < 0 ? 0 : n] = 0;
	close(fd);
	unlink(tmpl);
	first_elem = (t->argc > 2) ? argv_[2] : NULL;
}

static int check(const dcc_case_t *t)
{
	int nel = t->argc - 2;

	if (!t->open_ok && nel > 25) {      /* the limit is reported even when the bus cannot be opened */
		if (stub_calls != 0) { snprintf(why, sizeof(why), "too many elements but the library was called"); return 0; }
		if (!strstr(cap, "Too many elements")) { snprintf(why, sizeof(why), "bus not open and too many elements: limit message missing, got \"%.40s\"", cap); return 0; }
		return 1;
	}
	if (!t->open_ok) {
		if (stub_calls != 0) { snprintf(why, sizeof(why), "rbus not open but the library was called"); return 0; }
		if (cap[0]) { snprintf(why, sizeof(why), "rbus not open but printed \"%.40s\"", cap); return 0; }
		return 1;
	}
	if (nel > 25) {      /* more than the array holds: at most 25 (or none) may be passed on */
		if (stub_calls > 1 || (stub_calls == 1 && stub_cnt > 25)) { snprintf(why, sizeof(why), "library got count %d (> 25)", stub_cnt); return 0; }
		return 1;
	}
	if (stub_calls != 1) { snprintf(why, sizeof(why), "library called %d times, expected 1", stub_calls); return 0; }
	if (stub_cnt != nel) { snprintf(why, sizeof(why), "library got count %d, expected %d", stub_cnt, nel); return 0; }
	for (int i = 0; i < nel && i < 25; i++)
		if (stub_elems[i] != argv_[2 + i]) { snprintf(why, sizeof(why), "element %d is not argv[%d]", i, 2 + i); return 0; }
	if (t->lib_rc != 0) {
		snprintf(want, sizeof(want), "Failed to discover components. Error Code = %d\r\n", t->lib_rc);
	} else {
		int o = snprintf(want, sizeof(want), "Discovered components for the given elements.\r\n");
		if (t->ncomp == 0) snprintf(want + o, sizeof(want) - o, "\tNone\r\n");
		else for (int i = 0; i < t->ncomp; i++) o += snprintf(want + o, sizeof(want) - o, "\tComponent %d: Comp.%d\r\n", i + 1, i + 1);
	}
	if (strcmp(cap, want) != 0) { snprintf(why, sizeof(why), "printed \"%.60s\", expected \"%.60s\"", cap, want); return 0; }
	return 1;
}

extern "C" void run_all_tests_execute_discover_component_cmd(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("DCC_ONLY");

	for (int last = 0; last < 2; last++)
		for (int i = 0; execute_discover_component_cmd_suite[i].test_name != NULL; i++) {
			dcc_case_t *test = &execute_discover_component_cmd_suite[i];

			if (test->last != last) continue;
			if (only && strcmp(only, test->test_name) != 0) continue;
			printf("--- Running Test: %s ---\n", test->test_name);

			test_dcc(test);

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
	printf("\nexecute_discover_component_cmd: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
