/*
 * TEST RUNNER: insertElement_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the elem struct and the name string (exact-size heap objects of the runner). The tree nodes and
 * their name / fullName strings are allocated inside the library (malloc is intercepted, so every one has an ASan redzone behind it; a longer poison there would reach the next
 * chunk); buff[256] is covered by ASan's stack redzones. PASS = the resulting tree, the returned node and the replicate call equal the CORRECT behaviour computed by an
 * independent model of the registration (spec=1 rows: NULL and the tree unchanged). crash_* cases ABORT on the original: they run last and unforked (RIE_ONLY=<name> runs one
 * case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[600];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}

/* ---- reference model ---- */
struct rie_M { std::string name, full; int type; unsigned long h[7]; std::vector<rie_M *> kids; rie_M() : type(0) { memset(h, 0, sizeof(h)); } };
static void rie_handlers(unsigned long *h, int k) { for (int i = 0; i < 6; i++) h[i] = 0x1000UL * (unsigned long)(i + 1) + (unsigned long)k; }
static rie_M *rie_model_insert(rie_M *root, std::string name, int type, int k)
{
	if (type == RBUS_ELEMENT_TYPE_TABLE && name.size() > 4) {
		if (name.size() >= 5 && name.compare(name.size() - 5, 5, ".{i}.") == 0) name.resize(name.size() - 5);
		else if (name.compare(name.size() - 4, 4, ".{i}") == 0) name.resize(name.size() - 4);
	}
	std::vector<std::string> toks; std::string cur;
	for (size_t i = 0; i <= name.size(); i++) { if (i == name.size() || name[i] == '.') { if (!cur.empty()) toks.push_back(cur); cur.clear(); } else cur += name[i]; }
	if (toks.empty()) return NULL;
	rie_M *n = root;
	for (auto &t : toks) {
		rie_M *f = NULL; for (auto *c : n->kids) if (c->name == t) { f = c; break; }
		if (!f) { f = new rie_M; f->name = t; f->full = n == root ? t : n->full + "." + t; n->kids.push_back(f); }
		n = f;
	}
	n->type = type; unsigned long h[7]; rie_handlers(h, k);
	n->h[0] = h[0]; n->h[1] = h[1]; n->h[2] = h[2]; n->h[3] = h[3]; n->h[4] = h[4];
	if (type == RBUS_ELEMENT_TYPE_TABLE) {
		n->h[6] = h[5];
		bool has = false; for (auto *c : n->kids) if (c->name == "{i}") has = true;
		if (!has) { rie_M *r = new rie_M; r->name = "{i}"; r->full = n->full + ".{i}"; n->kids.push_back(r); }
	} else n->h[5] = h[5];
	return n;
}
static std::string rie_line(const std::string &full, const std::string &name, int type, const unsigned long *h)
{ char b[200]; snprintf(b, sizeof(b), "|%s|%d|%lx,%lx,%lx,%lx,%lx,%lx,%lx;", name.c_str(), type, h[0], h[1], h[2], h[3], h[4], h[5], h[6]); return full + b; }
static void rie_dump_model(rie_M *n, std::string &out, bool root) { out += rie_line(root ? "ROOT" : n->full, n->name, n->type, n->h); for (auto *c : n->kids) rie_dump_model(c, out, false); }
static void rie_dump_real(elementNode *n, std::string &out, bool root, int depth)
{
	for (; n; n = root ? NULL : n->nextSibling) {
		unsigned long h[7] = { (unsigned long)n->cbTable.getHandler, (unsigned long)n->cbTable.setHandler, (unsigned long)n->cbTable.tableAddRowHandler, (unsigned long)n->cbTable.tableRemoveRowHandler, (unsigned long)n->cbTable.eventSubHandler, (unsigned long)n->cbTable.methodHandler, (unsigned long)n->cbTable.tableSyncHandler };
		out += rie_line(root ? "ROOT" : (n->fullName ? n->fullName : "(null)"), root ? std::string("") : std::string(n->name ? n->name : "(null)"), (int)n->type, h);
		if (n->child && depth < 50) rie_dump_real(n->child, out, false, depth + 1);
	}
}
static void rie_set_elem(rbusDataElement_t *e, int type, int k)
{
	unsigned long h[7]; rie_handlers(h, k); e->type = (rbusElementType_t)type;
	e->cbTable.getHandler = (rbusGetHandler_t)h[0]; e->cbTable.setHandler = (rbusSetHandler_t)h[1]; e->cbTable.tableAddRowHandler = (rbusTableAddRowHandler_t)h[2];
	e->cbTable.tableRemoveRowHandler = (rbusTableRemoveRowHandler_t)h[3]; e->cbTable.eventSubHandler = (rbusEventSubHandler_t)h[4]; e->cbTable.methodHandler = (rbusMethodHandler_t)h[5];
}
static elementNode *rie_do(elementNode *root, const char *name, int type, int k)
{
	rbusDataElement_t e; memset(&e, 0, sizeof(e)); char *nm = mkstr(name); e.name = nm; rie_set_elem(&e, type, k);
	return insertElement(root, &e);
}

static int run(const rie_case_t *tc, int fork_it)
{
	elementNode *root = getEmptyElementNode(); rie_M mroot; mroot.name = ""; rie_calls.clear();
	if (tc->pre1) { rie_do(root, tc->pre1, tc->pre1type, 1); rie_model_insert(&mroot, tc->pre1, tc->pre1type, 1); }
	if (tc->pre2) { rie_do(root, tc->pre2, tc->pre2type, 2); rie_model_insert(&mroot, tc->pre2, tc->pre2type, 2); }
	std::string nm = tc->gen ? "Device." + std::string((size_t)tc->gen - 7, 'x') : std::string(tc->name ? tc->name : "");
	std::string before; rie_dump_real(root, before, true, 0);
	rbusDataElement_t *e = (rbusDataElement_t *)malloc(sizeof(*e) + ROD_GUARD); memset(e, 0, sizeof(*e)); rie_set_elem(e, tc->type, 3);
	char *name = tc->nulls == 3 ? NULL : mkstr(nm); e->name = name;
	elementNode *r = tc->nulls == 1 ? NULL : root; rbusDataElement_t *ep = tc->nulls == 2 ? NULL : e;
	rie_calls.clear();
	gp(e, sizeof(*e), true); if (name) gp(name, strlen(name) + 1, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { insertElement(r, ep); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	elementNode *ret = insertElement(r, ep);
	gp(e, sizeof(*e), false); if (name) gp(name, strlen(name) + 1, false);
	std::string got; rie_dump_real(root, got, true, 0);
	printf("    ret %s, %zu calls, tree %zu bytes\n", ret ? (ret->fullName ? ret->fullName : "(root)") : "NULL", rie_calls.size(), got.size()); fflush(stdout);

	if (tc->nulls >= 1 && tc->nulls <= 3 || tc->spec == 1) {
		if (ret != NULL) { snprintf(why, sizeof(why), "returned a node, expected NULL (name \"%.40s\")", nm.c_str()); return 0; }
		if (got != before) { snprintf(why, sizeof(why), "tree changed: \"%.200s\"", got.c_str()); return 0; }
		return 1;
	}
	rie_M *mn = rie_model_insert(&mroot, nm, tc->type, 3);
	std::string want; rie_dump_model(&mroot, want, true);
	if (!ret || !mn || !ret->fullName || mn->full != ret->fullName) { snprintf(why, sizeof(why), "returned \"%.60s\", expected \"%.60s\"", ret && ret->fullName ? ret->fullName : "(null)", mn ? mn->full.c_str() : "(null)"); return 0; }
	if (got != want) {
		size_t d = 0; while (d < got.size() && d < want.size() && got[d] == want[d]) d++;
		snprintf(why, sizeof(why), "tree differs at %zu: got \"%.90s\" expected \"%.90s\"", d, got.c_str() + (d > 20 ? d - 20 : 0), want.c_str() + (d > 20 ? d - 20 : 0)); return 0;
	}
	if (rie_calls.size() != 1 || rie_calls[0] != "replicate:" + mn->full) { snprintf(why, sizeof(why), "replicate call \"%.80s\" (%zu calls)", rie_calls.empty() ? "" : rie_calls[0].c_str(), rie_calls.size()); return 0; }
	return 1;
}

extern "C" void run_all_tests_insertElement(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RIE_ONLY");
	for (int i = 0; rie_suite[i].test_name != NULL; i++) {
		rie_case_t *test = &rie_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("insertElement: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
