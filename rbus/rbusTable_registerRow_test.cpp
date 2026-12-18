/*
 * TEST RUNNER: rbusTable_registerRow_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the tableName string, the alias string, the stand-in handle, every elementNode and name
 * string of the element tree; rowName[256] is covered by ASan's stack redzones. PASS = the return codes and the registerTableRow calls equal the CORRECT behaviour built here by
 * an independent reference. RTR_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[500];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
static std::string rtnorm(const std::string &e) { std::string p, t; for (size_t i = 0; i <= e.size(); i++) { if (i == e.size() || e[i] == '.') { if (!t.empty()) { if (!p.empty()) p += "."; p += t; } t.clear(); } else t += e[i]; } return p; }
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }
static elementNode *mk(std::vector<elementNode *> &nodes, std::vector<char *> &strs, const char *name, const std::string &full, elementNode *parent)
{
	elementNode *n = (elementNode *)malloc(sizeof(*n) + ROD_GUARD); memset(n, 0, sizeof(*n));
	n->name = mkstr(name); n->fullName = mkstr(full); n->parent = parent; pthread_mutex_init(&n->elmMutex, NULL);
	if (parent) { elementNode **l = &parent->child; while (*l) l = &(*l)->nextSibling; *l = n; }
	nodes.push_back(n); strs.push_back(n->name); strs.push_back(n->fullName);
	return n;
}

static int run(const rtreg_case_t *tc)
{
	std::vector<elementNode *> nodes; std::vector<char *> strs; rtreg_map.clear(); rtreg_calls.clear();
	elementNode *root = mk(nodes, strs, "", "", NULL);
	elementNode *dev = mk(nodes, strs, "Device", "Device", root);
	std::string table = tc->tlen ? "Device." + std::string((size_t)(tc->tlen - 8), 'x') + "." : std::string("Device.Tbl.");
	elementNode *tn = mk(nodes, strs, "T", table, dev);
	if (tc->table) rtreg_map.push_back(std::make_pair(rtnorm(table), tn));
	std::vector<std::string> mrows;   /* reference: registered rows (normalised) */
	if (tc->pre >= 0) { std::string r = rtnorm(table + std::to_string((unsigned)(unsigned long long)tc->pre)); rtreg_map.push_back(std::make_pair(r, tn)); mrows.push_back(r); }
	std::string alias = tc->alias == 1 ? "ali" : tc->alias == 2 ? "" : tc->alias == 3 ? std::string(300, 'a') : "";
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->elementRoot = root; h->m_handleType = tc->htype ? 0xE0E0 : 0xD0D0;
	char *tbl = mkstr(table); char *al = tc->alias ? mkstr(alias) : NULL;
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; const char *tp = tc->nulls == 2 ? NULL : tbl;
	for (elementNode *n : nodes) gp(n, sizeof(*n), true);
	for (char *s : strs) gp(s, strlen(s) + 1, true);
	gp(h, sizeof(*h), true); gp(tbl, strlen(tbl) + 1, true); if (al) gp(al, strlen(al) + 1, true);
	int calls = tc->twice ? 2 : 1; std::vector<rbusError_t> rets;
	for (int k = 0; k < calls; k++) rets.push_back(rbusTable_registerRow(hnd, tp, tc->inst, al));
	for (elementNode *n : nodes) gp(n, sizeof(*n), false);
	for (char *s : strs) gp(s, strlen(s) + 1, false);
	gp(h, sizeof(*h), false); gp(tbl, strlen(tbl) + 1, false); if (al) gp(al, strlen(al) + 1, false);
	printf("    ret %d%s, %zu registerTableRow calls\n", (int)rets[0], calls == 2 ? (" then " + std::to_string((int)rets[1])).c_str() : "", rtreg_calls.size()); fflush(stdout);

	/* reference */
	std::vector<std::string> want; std::vector<rbusError_t> wr;
	for (int k = 0; k < calls; k++) {
		rbusError_t r;
		if (tc->nulls) r = RBUS_ERROR_INVALID_INPUT;
		else if (tc->htype) r = RBUS_ERROR_INVALID_HANDLE;
		else {
			std::string row = table + std::to_string(tc->inst);
			bool exists = false; for (auto &x : mrows) if (x == rtnorm(row)) exists = true;
			if (row.size() >= 256) r = RBUS_ERROR_INVALID_INPUT;
			else if (exists || !tc->table) r = RBUS_ERROR_INVALID_INPUT;
			else { r = RBUS_ERROR_SUCCESS; mrows.push_back(rtnorm(row)); want.push_back("reg:" + table + "|" + (tc->alias ? alias : "(null)") + "|" + std::to_string(tc->inst)); }
		}
		wr.push_back(r);
	}
	for (int k = 0; k < calls; k++) if (rets[k] != wr[k]) { snprintf(why, sizeof(why), "call %d returned %d, expected %d", k + 1, (int)rets[k], (int)wr[k]); return 0; }
	if (rtreg_calls != want) { snprintf(why, sizeof(why), "registerTableRow calls \"%.160s\", expected \"%.160s\"", join(rtreg_calls).c_str(), join(want).c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusTable_registerRow(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("RTR_ONLY");
	for (int i = 0; rtreg_suite[i].test_name != NULL; i++) {
		rtreg_case_t *test = &rtreg_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusTable_registerRow: %d cases, %d passed, %d failed\n", pass + fail, pass, fail);
}
