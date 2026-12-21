/*
 * TEST RUNNER: instantiateTableRow_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every runner-allocated heap object the function reads: the table node and its fullName string, the
 * children of the table (before the template, the template tree, the existing rows) with their name strings, and the alias string (all exact-size). The new row nodes and their
 * name / fullName strings (and the alias copy) are allocated inside the library (malloc is intercepted, every one has an ASan redzone behind it; a longer poison there would reach the
 * next chunk); name[32] and duplicateNode's fullName[256] are covered by ASan's stack redzones.
 * PASS = the returned row, the table's child list (earlier children and rows unchanged and in place, the new row last), the new row tree (name, full name, type, callback table, parent
 * link) and its alias equal the CORRECT behaviour computed by an independent reference from the case description, and the template tree is unchanged. crash_* cases ABORT on the
 * original: they run last and unforked (ITR_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[700];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}

/* ---- row template description (used both to build the real nodes and by the reference) ---- */
struct ItT { std::string name; int type; int id; std::vector<ItT> kids; };
int it_next_id;
std::string it_cname(int i) { std::string s; s += (char)('a' + i % 26); s += (char)('a' + (i / 26) % 26); return s; }
ItT it_node(const std::string &name, int type) { ItT t; t.name = name; t.type = type; t.id = it_next_id++; return t; }
ItT it_build(int shape)
{
	it_next_id = 1;
	ItT r = it_node("{i}", 1);
	int c = 0;
	switch (shape) {
	case 1: { ItT *p = &r; for (int i = 0; i < 3; i++) { p->kids.push_back(it_node(it_cname(c++), 1 + c % 4)); p = &p->kids[0]; } break; }
	case 2: for (int i = 0; i < 2; i++) { ItT k = it_node(it_cname(c++), 1 + c % 4); for (int j = 0; j < 2; j++) k.kids.push_back(it_node(it_cname(c++), 1 + c % 4)); r.kids.push_back(k); } break;
	case 3: for (int i = 0; i < 5; i++) r.kids.push_back(it_node(it_cname(c++), 1 + c % 4)); break;
	default: break;
	}
	return r;
}
void it_pattern(void *cb, int id) { unsigned long *w = (unsigned long *)cb; for (size_t i = 0; i < sizeof(rbusElementCallbackTable_t) / sizeof(unsigned long); i++) w[i] = 0x1000UL * (i + 1) + (unsigned long)id; }

std::vector<std::pair<void *, size_t> > poisoned;
elementNode *it_plain(const std::string &name, elementNode *parent, bool noname)
{
	elementNode *n = (elementNode *)calloc(1, sizeof(*n) + ROD_GUARD);
	n->name = noname ? NULL : mkstr(name); n->parent = parent; n->type = (rbusElementType_t)1;
	poisoned.push_back({n, sizeof(*n)}); if (n->name) poisoned.push_back({n->name, name.size() + 1});
	return n;
}
elementNode *it_real(const ItT &t, elementNode *parent)
{
	elementNode *n = (elementNode *)calloc(1, sizeof(*n) + ROD_GUARD);
	n->name = mkstr(t.name); n->type = (rbusElementType_t)t.type; it_pattern(&n->cbTable, t.id); n->parent = parent;
	poisoned.push_back({n, sizeof(*n)}); poisoned.push_back({n->name, t.name.size() + 1});
	elementNode *prev = NULL;
	for (auto &k : t.kids) { elementNode *c = it_real(k, n); if (prev) prev->nextSibling = c; else n->child = c; prev = c; }
	return n;
}
unsigned long it_sum(const void *p, size_t n) { unsigned long s = 0; for (size_t i = 0; i < n; i++) s = s * 131 + ((const unsigned char *)p)[i]; return s; }
void it_expect(std::string &out, const ItT &t, const std::string &name, const std::string &parent_full, int level)
{
	char buf[1100];
	std::string full = parent_full + "." + name;
	unsigned char pat[sizeof(rbusElementCallbackTable_t)]; it_pattern(pat, t.id);
	snprintf(buf, sizeof(buf), "%d:%s|%s|%d|%lx;", level, name.c_str(), full.c_str(), t.type, it_sum(pat, sizeof(pat)));
	out += buf;
	for (auto &k : t.kids) it_expect(out, k, k.name, full, level + 1);
}
void it_actual(std::string &out, elementNode *n, elementNode *par, int level)
{
	char buf[1100];
	snprintf(buf, sizeof(buf), "%d:%s|%s|%d|%lx;", level, n->name ? n->name : "(null)", n->fullName ? n->fullName : "(null)", (int)n->type, it_sum(&n->cbTable, sizeof(n->cbTable)));
	out += buf;
	if (n->parent != par) out += "BADPARENT;";
	for (elementNode *c = n->child; c; c = c->nextSibling) it_actual(out, c, n, level + 1);
}
void it_src_dump(std::string &o, elementNode *n) { o += n->name ? n->name : "(null)"; o += "("; for (elementNode *c = n->child; c; c = c->nextSibling) it_src_dump(o, c); o += ")"; }

int run(const itr_case_t *tc, int fork_it)
{
	poisoned.clear();
	std::string tf = tc->table_full ? tc->table_full : "";
	if (tc->gen > 0) tf = "Device." + std::string((size_t)tc->gen - 7, 'T');
	ItT tpl = it_build(tc->shape);
	elementNode *table = (elementNode *)calloc(1, sizeof(*table) + ROD_GUARD);
	table->name = mkstr("Tbl"); table->fullName = mkstr(tf); poisoned.push_back({table, sizeof(*table)}); poisoned.push_back({table->name, 4}); poisoned.push_back({table->fullName, tf.size() + 1});
	std::vector<elementNode *> kids; elementNode *prev = NULL, *tplnode = NULL;
	auto link = [&](elementNode *c) { if (prev) prev->nextSibling = c; else table->child = c; prev = c; kids.push_back(c); };
	for (int i = 0; i < tc->npre; i++) link(it_plain("p" + std::to_string(i), table, tc->nulls == 2 && i == tc->npre - 1));
	if (tc->has_tpl) { tplnode = it_real(tpl, table); link(tplnode); }
	for (int i = 0; i < tc->nrows; i++) link(it_plain(std::to_string(i + 1), table, false));
	std::string alias_s = tc->alias_kind == 2 ? "alias" : tc->alias_kind == 3 ? std::string(100, 'A') : "";
	char *alias = tc->alias_kind == 0 ? NULL : mkstr(alias_s); if (alias) poisoned.push_back({alias, alias_s.size() + 1});
	std::string before; if (tplnode) it_src_dump(before, tplnode);
	elementNode *tp = tc->nulls == 1 ? NULL : table;
	for (auto &b : poisoned) gp(b.first, b.second, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { instantiateTableRow(tp, tc->inst, alias); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan / assert above)" : "survived", st);
		return aborted;
	}
	elementNode *ret = instantiateTableRow(tp, tc->inst, alias);
	for (auto &b : poisoned) gp(b.first, b.second, false);
	printf("    ret %p\n", (void *)ret); fflush(stdout);

	/* reference */
	bool created = tc->nulls != 1 && tc->has_tpl;   /* NULL table: NULL; a child without name is skipped by the search */
	std::string want, got;
	for (size_t i = 0; i < kids.size(); i++) want += "K" + std::to_string(i) + ";";
	if (created) it_expect(want, tpl, std::to_string(tc->inst), tf, 0);
	size_t idx = 0; elementNode *c = table->child;
	for (; c && idx < kids.size(); c = c->nextSibling, idx++) got += c == kids[idx] ? "K" + std::to_string(idx) + ";" : "K?;";
	elementNode *newrow = c;
	for (; c; c = c->nextSibling) it_actual(got, c, table, 0);
	std::string after; if (tplnode) it_src_dump(after, tplnode);
	why[0] = 0;
	if (created ? ret != newrow : ret != NULL) { snprintf(why, sizeof(why), "returned %p, expected %p", (void *)ret, created ? (void *)newrow : NULL); return 0; }
	if (got != want) { snprintf(why, sizeof(why), "tree \"%.300s\", expected \"%.300s\"", got.c_str(), want.c_str()); return 0; }
	if (after != before) { snprintf(why, sizeof(why), "template tree changed"); return 0; }
	if (created) {
		if (tc->alias_kind == 0 ? ret->alias != NULL : (ret->alias == NULL || alias_s != ret->alias)) { snprintf(why, sizeof(why), "alias \"%s\", expected %s", ret->alias ? ret->alias : "(null)", tc->alias_kind == 0 ? "(null)" : alias_s.c_str()); return 0; }
		if (tc->alias_kind != 0 && ret->alias == alias) { snprintf(why, sizeof(why), "alias not copied"); return 0; }
	}
	return 1;
}
}

extern "C" void run_all_tests_instantiateTableRow(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("ITR_ONLY");
	for (int i = 0; itr_suite[i].test_name != NULL; i++) {
		itr_case_t *test = &itr_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("instantiateTableRow: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
