/*
 * TEST RUNNER: rbusHandle_FetchGetMultiTimeout_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the stand-in handle struct and behind the program-name string that __progname is pointed at for
 * the case (an exact-size heap object, restored afterwards); fileName[128] is covered by ASan's stack redzones. PASS = the return value and the ordered calls equal the CORRECT
 * behaviour built here by an independent reference with std::string. No case aborts the original (FGM_ONLY=<name> runs one case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

extern uint32_t fgm_ret;
static char why[700];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}

static int run(const fgm_case_t *tc)
{
	char *saved = __progname;
	std::string pn = tc->proglen < 0 ? std::string("main") : std::string((size_t)tc->proglen, 'p');
	char *prog = mkstr(pn);
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h));
	h->timeoutValues.getMultiTimeout = tc->def; h->timeoutValues.getTimeout = tc->def + 1; h->timeoutValues.setTimeout = tc->def + 2; h->timeoutValues.setMultiTimeout = tc->def + 3;
	fgm_calls.clear(); fgm_ret = tc->ret;
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h;
	__progname = prog;
	gp(h, sizeof(*h), true); gp(prog, pn.size() + 1, true);
	uint32_t got = rbusHandle_FetchGetMultiTimeout(hnd);
	gp(h, sizeof(*h), false); gp(prog, pn.size() + 1, false);
	__progname = saved;
	printf("    got %u, %zu calls\n", got, fgm_calls.size()); fflush(stdout);

	std::vector<std::string> want;
	uint32_t wret = 0;
	if (tc->nulls != 1) { want.push_back("fetch:/tmp/rbus_" + pn + "_timeout_get_wildcard_query|" + std::to_string(tc->def)); wret = tc->ret; }
	free(prog); free(h);
	if (got != wret) { snprintf(why, sizeof(why), "returned %u, expected %u", got, wret); return 0; }
	if (fgm_calls != want) { std::string g, w; for (auto &c : fgm_calls) g += c + ","; for (auto &c : want) w += c + ","; snprintf(why, sizeof(why), "calls \"%.250s\", expected \"%.250s\"", g.c_str(), w.c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusHandle_FetchGetMultiTimeout(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("FGM_ONLY");
	for (int i = 0; fgm_suite[i].test_name != NULL; i++) {
		fgm_case_t *test = &fgm_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusHandle_FetchGetMultiTimeout: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
