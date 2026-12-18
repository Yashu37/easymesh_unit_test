/*
 * TEST RUNNER: rbus_open_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the componentName string, behind the *handle cell, behind every handle already open and
 * its name string (so a read or write past them is reported by ASan as use-after-poison); filename[256] is covered by ASan's stack redzones, and the handles the function
 * allocates itself are plain heap blocks where ASan reports a double free / use-after-free. PASS = the return code, the ordered stand-in calls, the handle list and the returned
 * handle equal the CORRECT behaviour built here by an independent reference. crash_* cases ABORT on the original: they run last and unforked (RO_ONLY=<name> runs one case,
 * FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[500];
static int rconn;
static int last_id = 0;   /* sLastComponentId inside rbus_open: ids of successful opens only */
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
static rbusHandle_t mkhandle(const std::string &name, int id)
{
	struct _rbusHandle *h = (struct _rbusHandle *)rt_calloc(1, sizeof(struct _rbusHandle));   /* rbus_close frees it with rt_free, like the real one */
	h->componentName = mkstr(name); h->componentId = id;
	return h;
}
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }

static int run(const ropen_case_t *tc, int fork_it)
{
	std::string name = std::string(tc->name) + std::string((size_t)tc->namepad, 'n');
	ropen_list.clear(); ropen_calls.clear(); ropen_conn = NULL;
	std::vector<std::string> mlist; bool mconn = false;
	std::vector<rbusHandle_t> pre;
	if (tc->reopen) { rbusHandle_t h = mkhandle(name, 900); ropen_list.push_back(h); pre.push_back(h); mlist.push_back(name); }
	for (int i = 0; i < tc->others; i++) { std::string n = "other" + std::to_string(i); rbusHandle_t h = mkhandle(n, 800 + i); ropen_list.push_back(h); pre.push_back(h); mlist.push_back(n); }
	if (tc->conn || tc->reopen || tc->others) { ropen_conn = &rconn; mconn = true; }
	ropen_broker_rc = tc->broker_rc; ropen_reg_rc = tc->reg_rc; ropen_tmo_rc = tc->tmo_rc;
	char *nm = mkstr(name);
	rbusHandle_t *cell = (rbusHandle_t *)malloc(sizeof(rbusHandle_t) + ROD_GUARD); *cell = NULL;
	rbusHandle_t *hp = (tc->nulls & 1) ? NULL : cell; const char *np = (tc->nulls & 2) ? NULL : nm;
	gp(nm, strlen(nm) + 1, true); gp(cell, sizeof(*cell), true);
	for (rbusHandle_t h : pre) { gp(h, sizeof(*h), true); gp(h->componentName, strlen(h->componentName) + 1, true); }
	__asan_unpoison_memory_region(cell, sizeof(*cell));
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbus_open(hp, np); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbus_open(hp, np);
	for (rbusHandle_t h : ropen_list) { bool was = false; for (rbusHandle_t p : pre) if (p == h) was = true; if (was) { gp(h, sizeof(*h), false); gp(h->componentName, strlen(h->componentName) + 1, false); } }
	gp(nm, strlen(nm) + 1, false); gp(cell, sizeof(*cell), false);
	printf("    ret %d, %zu calls, %zu open handles\n", (int)ret, ropen_calls.size(), ropen_list.size()); fflush(stdout);

	/* reference */
	std::vector<std::string> want; rbusError_t wret = RBUS_ERROR_SUCCESS; bool ok = false;
	if (tc->nulls) wret = RBUS_ERROR_INVALID_INPUT;
	else {
		if (tc->reopen) { want.push_back("close:" + name); mlist.erase(mlist.begin()); if (mlist.empty() && mconn) { want.push_back("closebroker"); mconn = false; } }
		want.push_back("pre:1");
		int stage = 0;   /* 1 full, 2 broker, 3 register, 4 timeouts, 0 ok */
		if (mlist.size() >= 16) stage = 1;
		else {
			if (!mconn) { want.push_back("broker:" + name); if (tc->broker_rc) stage = 2; else mconn = true; }
			if (!stage) { want.push_back("register:" + name); if (tc->reg_rc) stage = 3; }
			if (!stage) { want.push_back("timeouts"); if (tc->tmo_rc) stage = 4; }
		}
		if (stage == 0) { want.push_back("add:" + name); mlist.push_back(name); ok = true; }
		else {
			wret = stage == 1 ? RBUS_ERROR_OUT_OF_RESOURCES : RBUS_ERROR_BUS_ERROR;
			if (stage == 4) want.push_back("unregister:" + name);
			if (stage >= 3) {
				if (mconn && mlist.empty()) want.push_back("unregdisc");
				if (mconn && mlist.empty()) { want.push_back("closebroker"); mconn = false; }
			}
			if (mlist.empty()) want.push_back("pre:0");
		}
	}
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); return 0; }
	if (ropen_calls != want) { snprintf(why, sizeof(why), "calls \"%.150s\", expected \"%.150s\"", join(ropen_calls).c_str(), join(want).c_str()); return 0; }
	std::vector<std::string> got; for (rbusHandle_t h : ropen_list) got.push_back(h->componentName);
	if (got != mlist) { snprintf(why, sizeof(why), "handle list \"%.120s\", expected \"%.120s\"", join(got).c_str(), join(mlist).c_str()); return 0; }
	if ((ropen_conn != NULL) != mconn) { snprintf(why, sizeof(why), "broker connection %s, expected %s", ropen_conn ? "open" : "closed", mconn ? "open" : "closed"); return 0; }
	if (!tc->nulls && !ok && *cell != NULL) { snprintf(why, sizeof(why), "*handle written on a failed open"); return 0; }
	if (ok) {
		rbusHandle_t h = *cell;
		if (!h || h != ropen_list.back()) { snprintf(why, sizeof(why), "returned handle is not the one added to the list"); return 0; }
		if (strcmp(h->componentName, name.c_str()) != 0 || h->componentName == nm) { snprintf(why, sizeof(why), "componentName not an own copy of the name"); return 0; }
		if (h->componentId != last_id + 1) { snprintf(why, sizeof(why), "componentId %d, expected %d", (int)h->componentId, last_id + 1); return 0; }
		last_id++;
		if (h->m_connection != ropen_conn || h->eventSubs == NULL || h->messageCallbacks == NULL || h->m_handleType != 0xD0D0) { snprintf(why, sizeof(why), "handle fields (connection / vectors / type) wrong"); return 0; }
		char fn[300]; snprintf(fn, sizeof(fn), "/tmp/.rbus/%d_%d", (int)getpid(), (int)h->componentId); remove(fn);
	}
	return 1;
}

extern "C" void run_all_tests_rbus_open(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RO_ONLY");
	for (int i = 0; ropen_suite[i].test_name != NULL; i++) {
		ropen_case_t *test = &ropen_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbus_open: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
