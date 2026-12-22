/*
 * TEST RUNNER: rtRouted_ShouldLimitLog_test
 *
 * Plays each row (a sequence of fake-clock advances and calls) against sl_rtRouted_ShouldLimitLog and against an independent reference model kept in the runner: the model remembers the whole
 * last expression and the time it was logged; the same expression within 60000 ms -> false, at or after 60000 ms -> true (window restarts), a different one -> true.
 * Poison (here, never in the handler): every expression is an exact-size heap string with ROD_GUARD bytes behind its NUL (guard inside the same chunk, poisoned from the NUL on), so a read past the
 * terminator is reported as use-after-poison; the function's own storedTopicExp[128] is a static array covered by ASan's global redzone.
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". SL_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[400];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

std::string mstored = ""; long long mstoredMs = 0; long long clockBase = 100000000LL;   /* ~1.2 days of uptime in ms: rtTime_Now is a monotonic clock */
int resetN = 0;

bool model(const std::string &e, long long now)
{
	if (e == mstored) { if (now - mstoredMs >= 60000) { mstoredMs = now; return true; } return false; }
	mstored = e; mstoredMs = now; return true;
}
std::string expr(int id)
{
	switch (id) { case 0: return "A"; case 1: return "B"; case 2: return ""; case 3: return std::string(126, 'x'); case 4: return std::string(127, 'x'); case 5: return std::string(128, 'x');
		case 6: return std::string(300, 'y'); case 7: return std::string(299, 'y') + "z"; default: return ""; }
}
bool callImpl(int id, const std::string &s)
{
	char *p = NULL;
	if (id != 9) { p = (char *)malloc(s.size() + 1 + ROD_GUARD); memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1); __asan_poison_memory_region(p + s.size() + 1, ROD_GUARD); }
	bool r = sl_rtRouted_ShouldLimitLog(p);
	if (p) { __asan_unpoison_memory_region(p + s.size() + 1, ROD_GUARD); free(p); }
	return r;
}

int run(const sl_case_t *tc)
{
	why[0] = 0; int ok = 1;
	if (sl_clock_ms == 0) sl_clock_ms = clockBase;
	if (!tc->no_reset) {
		sl_clock_ms += 1000;
		std::string r = "reset-" + std::to_string(++resetN);
		bool want = model(r, sl_clock_ms), got = callImpl(0, r);
		CHECK(got == want && got, "the priming call of a new expression was not logged");
	}
	std::string trace;
	for (int i = 0; i < tc->nsteps && ok; i++) {
		sl_clock_ms += tc->st[i].adv_ms;
		int id = tc->st[i].id;
		if (id == 9) { bool got = callImpl(9, ""); CHECK(got == true, "a NULL expression must not suppress the log line (expected true)"); continue; }   /* the model state is untouched */
		std::string e = expr(id);
		bool want = model(e, sl_clock_ms), got = callImpl(id, e);
		char b[80]; snprintf(b, sizeof b, " [%d:%s]", i, got ? "log" : "limit"); trace += b;
		if (got != want) { char m[200]; snprintf(m, sizeof m, "call %d (expression id %d, +%lld ms) returned %s, expected %s", i, id, tc->st[i].adv_ms, got ? "true (log)" : "false (limited)", want ? "true (log)" : "false (limited)"); CHECK(0, m); }
	}
	printf("   %s\n", trace.c_str()); fflush(stdout);
	return ok;
}
}

extern "C" void run_all_tests_rtRouted_ShouldLimitLog(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("SL_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; sl_suite[i].test_name != NULL; i++) {
		sl_case_t *test = &sl_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFSIGNALED(st) || (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED =====\n", test->test_name); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rtRouted_ShouldLimitLog: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
