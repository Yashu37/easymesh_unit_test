/*
 * TEST RUNNER: unregisterTableRow_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the table fullName string, behind the row fullName string, behind the table and row
 * elementNode objects and behind the stand-in handle (all exact size), so a read past any of them is reported by ASan as use-after-poison; the row (name and node) is FREED by
 * the deleteTableRow stand-in, so any use of rowInstElem after the deletion is a use-after-free; the handler's tableName[256] stack array is covered by ASan's stack redzones.
 * PASS = the recorded calls (op, name, subscriptions pointer, flag, row name) equal the CORRECT behaviour in the construct file. crash_* cases ABORT on the original: they run last
 * and unforked (UTR_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[300];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(char first, size_t n)
{
	char *p = (char *)malloc(n + 1 + ROD_GUARD);
	memset(p, 0x5A, n + 1 + ROD_GUARD);
	memset(p, 'x', n); p[0] = first; p[n] = 0;
	return p;
}
static std::string cut(const std::string &s) { return s.size() > 255 ? s.substr(0, 255) : s; }

static int run(const utr_case_t *tc, int fork_it)
{
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD);
	memset(h, 0, sizeof(*h)); pthread_mutex_init(&h->handle_subsMutex, NULL);
	int subs_obj = 0; h->subscriptions = tc->subs ? (void *)&subs_obj : NULL;
	elementNode *table = (elementNode *)malloc(sizeof(*table) + ROD_GUARD); table->parent = NULL; table->fullName = mkstr('T', (size_t)tc->tlen);
	elementNode *row = (elementNode *)malloc(sizeof(*row) + ROD_GUARD);
	row->parent = tc->kind == 4 ? NULL : table; row->fullName = tc->kind == 3 ? NULL : mkstr('R', (size_t)tc->rlen);
	std::string rname = row->fullName ? std::string(row->fullName) : std::string(), tname(table->fullName);
	utr_calls.clear(); utr_pub_rc = tc->pub_rc;
	rbusHandle_t hnd = tc->kind == 2 ? NULL : (rbusHandle_t)h;
	elementNode *rowArg = tc->kind == 1 ? NULL : row;
	gp(h, sizeof(*h), true); gp(table, sizeof(*table), true); gp(row, sizeof(*row), true);
	gp(table->fullName, (size_t)tc->tlen + 1, true); if (row->fullName) gp(row->fullName, (size_t)tc->rlen + 1, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { unregisterTableRow(hnd, rowArg); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	unregisterTableRow(hnd, rowArg);
	printf("    %zu recorded calls\n", utr_calls.size()); fflush(stdout);
	gp(h, sizeof(*h), false); gp(table, sizeof(*table), false); gp(table->fullName, (size_t)tc->tlen + 1, false);
	/* reference */
	std::vector<utr_call_t> want;
	if (tc->kind == 0) {
		want.push_back({'V', rname, NULL, 0, ""});
		if (tc->subs) want.push_back({'S', rname, (void *)&subs_obj, 0, ""});
		want.push_back({'D', rname, row, 0, ""});
		want.push_back({'P', cut(tname + "."), NULL, (int)RBUS_EVENT_OBJECT_DELETED, rname});
	}
	if (utr_calls.size() != want.size()) { snprintf(why, sizeof(why), "%zu calls, expected %zu", utr_calls.size(), want.size()); return 0; }
	for (size_t i = 0; i < want.size(); i++) {
		const utr_call_t &a = utr_calls[i], &w = want[i];
		if (a.op != w.op || a.name != w.name || a.ptr != w.ptr || a.flag != w.flag || a.row != w.row) { snprintf(why, sizeof(why), "call %zu: %c \"%.40s\" flag %d row \"%.20s\", expected %c \"%.40s\" flag %d row \"%.20s\"", i, a.op, a.name.c_str(), a.flag, a.row.c_str(), w.op, w.name.c_str(), w.flag, w.row.c_str()); return 0; }
	}
	return 1;
}

extern "C" void run_all_tests_unregisterTableRow(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("UTR_ONLY");
	for (int i = 0; unregisterTableRow_suite[i].test_name != NULL; i++) {
		utr_case_t *test = &unregisterTableRow_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("unregisterTableRow: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
