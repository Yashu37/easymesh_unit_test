/*
 * TEST RUNNER: rbusTable_getRowNames_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the tableName string, the stand-in handle, the private connection object and the rowNames
 * pointer cell, and - behind the end of the response message data (poisoned by the stand-in's hook, which lives here) - the unused tail of the msgpack buffer, so a read past
 * the last item of the response is reported by ASan as use-after-poison; fullName[256] is covered by ASan's stack redzones. PASS = the return code, the request and the row
 * list equal the CORRECT behaviour built here by an independent reference. crash_* cases ABORT on the original: they run last and unforked (RGR_ONLY=<name> runs one case,
 * FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "rbuscore_message.h"

static char why[500];
static uint8_t *hook_b; static size_t hook_tail;
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
static void hook(rbusMessage m)
{
	uint8_t *b = NULL; uint32_t n = 0; rbusMessage_ToBytes(m, &b, &n);
	size_t tail = n < 8000 ? 8192 - n : 0; if (tail > ROD_GUARD) tail = ROD_GUARD;
	hook_b = b + n; hook_tail = tail; if (tail) __asan_poison_memory_region(b + n, tail);
}
static rbusError_t mapcore(int e)
{
	switch (e) { case 0: return RBUS_ERROR_SUCCESS; case 2: return RBUS_ERROR_INVALID_INPUT; case 4: return RBUS_ERROR_SESSION_ALREADY_EXIST; case 7: return RBUS_ERROR_TIMEOUT; case 17: return RBUS_ERROR_DESTINATION_NOT_FOUND; default: return RBUS_ERROR_BUS_ERROR; }
}
static rbusError_t maplegacy(int e)
{
	switch (e) { case 101: return RBUS_ERROR_OUT_OF_RESOURCES; case 190: return RBUS_ERROR_OUT_OF_RESOURCES; case 191: return RBUS_ERROR_TIMEOUT; case 192: return RBUS_ERROR_DESTINATION_NOT_FOUND; case 9008: return RBUS_ERROR_NOT_WRITABLE; default: return RBUS_ERROR_BUS_ERROR; }
}

static int run(const rgrn_case_t *tc, int fork_it)
{
	std::string table = tc->tlen ? std::string((size_t)tc->tlen - 1, 't') + "." : std::string("Device.Tbl.");
	rgrn_reqs.clear(); rgrn_core_rc = tc->core_rc; rgrn_ret = tc->ret; rgrn_count = tc->count; rgrn_rows = tc->rows; rgrn_alias = tc->alias; rgrn_inst = tc->inst;
	static int dummy_a, dummy_b;
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h));
	h->m_handleType = tc->htype ? 0xE0E0 : 0xD0D0; h->m_connection = tc->nulls == 4 ? NULL : (void *)&dummy_a;
	rgrn_priv_conn = tc->priv ? (void *)&dummy_b : NULL;
	char *tbl = mkstr(table);
	rbusRowName_t **cell = (rbusRowName_t **)malloc(sizeof(*cell) + ROD_GUARD); *cell = (rbusRowName_t *)0x1;
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; const char *tp = tc->nulls == 2 ? NULL : tbl; rbusRowName_t **rp = tc->nulls == 3 ? NULL : cell;
	gp(h, sizeof(*h), true); gp(tbl, strlen(tbl) + 1, true); gp(cell, sizeof(*cell), true);
	hook_tail = 0; rgrn_after_response = hook;
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusTable_getRowNames(hnd, tp, rp); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbusTable_getRowNames(hnd, tp, rp);
	if (hook_tail) __asan_unpoison_memory_region(hook_b, hook_tail);
	gp(h, sizeof(*h), false); gp(tbl, strlen(tbl) + 1, false); gp(cell, sizeof(*cell), false);
	printf("    ret %d, %zu requests\n", (int)ret, rgrn_reqs.size()); fflush(stdout);
	rbusRowName_t *list = *cell;

	/* reference */
	rbusError_t wret = RBUS_ERROR_SUCCESS; bool refused = tc->nulls == 1 || tc->nulls == 2 || tc->nulls == 3 || tc->htype; bool sent = false; int wcount = 0;
	if (tc->nulls == 1 || tc->nulls == 2 || tc->nulls == 3) wret = RBUS_ERROR_INVALID_INPUT;
	else if (tc->htype) wret = RBUS_ERROR_INVALID_HANDLE;
	else {
		bool conn = tc->priv || tc->nulls != 4;
		if (!conn) wret = mapcore(4);
		else if (table.size() >= 256) wret = mapcore(2);
		else { sent = true;
			if (tc->core_rc) wret = mapcore(tc->core_rc);
			else if (tc->ret == 0 || tc->ret == 100) { if (tc->count > tc->rows) wret = RBUS_ERROR_INVALID_RESPONSE_FROM_DESTINATION; else wcount = tc->count > 0 ? tc->count : 0; }
			else if (tc->ret > 100) wret = maplegacy(tc->ret);
			else wret = (rbusError_t)tc->ret; }
	}
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); return 0; }
	if (sent != (rgrn_reqs.size() == 1)) { snprintf(why, sizeof(why), "%zu requests, expected %d", rgrn_reqs.size(), sent ? 1 : 0); return 0; }
	if (sent) {
		rgrn_req_t &r = rgrn_reqs[0];
		if (r.table != table + "|METHOD_GETPARAMETERNAMES" || r.a != -1 || r.b != 1) { snprintf(why, sizeof(why), "request \"%.60s\" %d %d wrong", r.table.c_str(), r.a, r.b); return 0; }
		if (r.conn != (tc->priv ? (void *)&dummy_b : (void *)&dummy_a)) { snprintf(why, sizeof(why), "request sent over the wrong connection"); return 0; }
	}
	if (!refused && tc->nulls != 4 && list != NULL && wcount == 0) { snprintf(why, sizeof(why), "rowNames not NULL for no rows"); return 0; }
	if (wcount == 0 && !(list == NULL || list == (rbusRowName_t *)0x1)) { snprintf(why, sizeof(why), "rowNames not NULL for no rows"); return 0; }
	if (wcount > 0) {
		rbusRowName_t *r = list; int i = 0; int bad = 0;
		for (; r && i < wcount + 1; r = (rbusRowName_t *)r->next, i++) {
			if (i >= wcount) break;
			int32_t inst = tc->inst == 1 ? 0 : tc->inst == 2 ? 2147483647 : tc->inst == 3 ? -7 : i + 1;
			std::string al = tc->alias == 1 ? "alias" + std::to_string(i) : tc->alias == 2 ? ((i & 1) ? "alias" + std::to_string(i) : "") : tc->alias == 3 ? std::string(300, 'a') : "";
			std::string name = table + std::to_string(inst) + ".";
			if (!r->name || name != r->name) { snprintf(why, sizeof(why), "row %d name \"%.60s\"(%zu), expected \"%.60s\"(%zu)", i, r->name ? r->name : "(null)", r->name ? strlen(r->name) : 0, name.c_str(), name.size()); bad = 1; break; }
			if ((int32_t)r->instNum != inst) { snprintf(why, sizeof(why), "row %d instNum %u, expected %d", i, r->instNum, inst); bad = 1; break; }
			if (al.empty() ? r->alias != NULL : (!r->alias || al != r->alias)) { snprintf(why, sizeof(why), "row %d alias wrong", i); bad = 1; break; }
			if ((i < wcount - 1) != (r->next != NULL)) { snprintf(why, sizeof(why), "row %d next pointer wrong", i); bad = 1; break; }
		}
		if (!bad && i != wcount) { snprintf(why, sizeof(why), "%d rows in the list, expected %d", i, wcount); bad = 1; }
		if (bad) return 0;
	}
	return 1;
}

extern "C" void run_all_tests_rbusTable_getRowNames(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RGR_ONLY");
	for (int i = 0; rgrn_suite[i].test_name != NULL; i++) {
		rgrn_case_t *test = &rgrn_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusTable_getRowNames: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
