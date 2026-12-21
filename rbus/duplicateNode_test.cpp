/*
 * TEST RUNNER: duplicateNode_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every runner-allocated heap object the function reads: the source nodes and their name strings,
 * the parent node and its fullName string, the existing child nodes and the name argument (all exact-size). The new nodes and their name / fullName strings are allocated inside the
 * library (malloc is intercepted, every one has an ASan redzone behind it; a longer poison there would reach the next chunk); fullName[256] is covered by ASan's stack redzones.
 * PASS = the returned node, the parent's child list (existing children first, then the copy) and every new node (name, full name, type, callback table, parent link) equal the
 * CORRECT behaviour computed by an independent reference from the case description, and the source tree is unchanged. crash_* cases ABORT on the original: they run last and
 * unforked (DN_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

static char why[700];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}

/* ---- source tree description (used both to build the real nodes and by the reference) ---- */
struct dn_T { std::string name; int type; int id; std::vector<dn_T> kids; };
static int dn_next_id;
static std::string dn_cname(int i) { std::string s; s += (char)('a' + i % 26); s += (char)('a' + (i / 26) % 26); return s; }
static dn_T dn_node(const std::string &name, int type) { dn_T t; t.name = name; t.type = type; t.id = dn_next_id++; return t; }
static dn_T dn_build(int shape, int type)
{
	dn_next_id = 1;
	dn_T r = dn_node("src", type);
	int c = 0;
	switch (shape) {
	case 1: { dn_T *p = &r; for (int i = 0; i < 3; i++) { p->kids.push_back(dn_node(dn_cname(c++), 1 + c % 4)); p = &p->kids[0]; } break; }
	case 2: for (int i = 0; i < 2; i++) { dn_T k = dn_node(dn_cname(c++), 1 + c % 4); for (int j = 0; j < 2; j++) k.kids.push_back(dn_node(dn_cname(c++), 1 + c % 4)); r.kids.push_back(k); } break;
	case 3: { dn_T *p = &r; for (int i = 0; i < 40; i++) { p->kids.push_back(dn_node(dn_cname(c++), 1 + c % 4)); p = &p->kids[0]; } break; }
	case 4: for (int i = 0; i < 5; i++) r.kids.push_back(dn_node(dn_cname(c++), 1 + c % 4)); break;
	case 5: { r.kids.push_back(dn_node(dn_cname(c++), 1 + c % 4)); dn_T k = dn_node(dn_cname(c++), 1 + c % 4); for (int j = 0; j < 3; j++) k.kids.push_back(dn_node(dn_cname(c++), 1 + c % 4)); r.kids.push_back(k); break; }
	default: break;
	}
	return r;
}
static void dn_pattern(void *cb, int id) { unsigned long *w = (unsigned long *)cb; for (size_t i = 0; i < sizeof(rbusElementCallbackTable_t) / sizeof(unsigned long); i++) w[i] = 0x1000UL * (i + 1) + (unsigned long)id; }

static std::vector<std::pair<void *, size_t> > poisoned;
static elementNode *dn_real(const dn_T &t, elementNode *parent)
{
	elementNode *n = (elementNode *)calloc(1, sizeof(*n) + ROD_GUARD);
	n->name = mkstr(t.name); n->type = (rbusElementType_t)t.type; dn_pattern(&n->cbTable, t.id); n->parent = parent;
	poisoned.push_back({n, sizeof(*n)}); poisoned.push_back({n->name, t.name.size() + 1});
	elementNode **tail = &n->child; elementNode *prev = NULL;
	for (auto &k : t.kids) { elementNode *c = dn_real(k, n); if (prev) prev->nextSibling = c; else *tail = c; prev = c; }
	return n;
}

/* expected dump of the copy of t placed under (full name of its parent) */
static void dn_expect(std::string &out, const dn_T &t, const std::string &name, const std::string &parent_full, int level)
{
	char buf[1100];
	std::string full = parent_full + "." + name;
	unsigned char pat[sizeof(rbusElementCallbackTable_t)]; dn_pattern(pat, t.id);
	unsigned long sum = 0; for (size_t i = 0; i < sizeof(pat); i++) sum = sum * 131 + pat[i];
	snprintf(buf, sizeof(buf), "%d:%s|%s|%d|%lx;", level, name.c_str(), full.c_str(), t.type, sum);
	out += buf;
	for (auto &k : t.kids) dn_expect(out, k, k.name, full, level + 1);
}
static void dn_actual(std::string &out, elementNode *n, elementNode *par, int level)
{
	char buf[1100];
	unsigned long sum = 0; for (size_t i = 0; i < sizeof(n->cbTable); i++) sum = sum * 131 + ((unsigned char *)&n->cbTable)[i];
	snprintf(buf, sizeof(buf), "%d:%s|%s|%d|%lx;", level, n->name ? n->name : "(null)", n->fullName ? n->fullName : "(null)", (int)n->type, sum);
	out += buf;
	if (n->parent != par) out += "BADPARENT;";
	for (elementNode *c = n->child; c; c = c->nextSibling) dn_actual(out, c, n, level + 1);
}
static void dn_src_dump(std::string &o, elementNode *n) { o += n->name; o += "("; for (elementNode *c = n->child; c; c = c->nextSibling) dn_src_dump(o, c); o += ")"; }

static int run(const dn_case_t *tc, int fork_it)
{
	poisoned.clear();
	dn_T src = dn_build(tc->shape, tc->type);
	std::string top = tc->top_name, pf = tc->parent_full;
	if (tc->gen > 0) top = std::string((size_t)tc->gen - pf.size() - 1, 'x');
	elementNode *source = dn_real(src, NULL);
	elementNode *parent = (elementNode *)calloc(1, sizeof(*parent) + ROD_GUARD);
	parent->name = mkstr("par"); parent->fullName = tc->nulls == 4 ? NULL : mkstr(pf); poisoned.push_back({parent, sizeof(*parent)}); poisoned.push_back({parent->name, 4}); if (parent->fullName) poisoned.push_back({parent->fullName, pf.size() + 1});
	std::vector<elementNode *> sibs; elementNode *prev = NULL;
	for (int i = 0; i < tc->nsib; i++) {
		elementNode *s = (elementNode *)calloc(1, sizeof(*s) + ROD_GUARD); s->name = mkstr("s" + std::to_string(i)); s->fullName = mkstr(pf + ".s" + std::to_string(i)); s->parent = parent;
		poisoned.push_back({s, sizeof(*s)}); poisoned.push_back({s->name, strlen(s->name) + 1}); poisoned.push_back({s->fullName, strlen(s->fullName) + 1});
		if (prev) prev->nextSibling = s; else parent->child = s; prev = s; sibs.push_back(s);
	}
	char *nm = tc->nulls == 3 ? NULL : mkstr(top); if (nm) poisoned.push_back({nm, top.size() + 1});
	std::string src_before; dn_src_dump(src_before, source);
	elementNode *sp = tc->nulls == 1 ? NULL : source, *pp = tc->nulls == 2 ? NULL : parent;
	for (auto &b : poisoned) gp(b.first, b.second, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { duplicateNode(sp, pp, nm); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	elementNode *ret = duplicateNode(sp, pp, nm);
	for (auto &b : poisoned) gp(b.first, b.second, false);
	printf("    ret %p\n", (void *)ret); fflush(stdout);

	/* reference */
	std::string want, got;
	bool created = tc->nulls == 0;
	for (int i = 0; i < tc->nsib; i++) want += "SIB" + std::to_string(i) + ";";
	if (created) dn_expect(want, src, top, pf, 0);
	int idx = 0; elementNode *c = parent->child;
	for (; c && idx < tc->nsib; c = c->nextSibling, idx++) got += c == sibs[idx] ? "SIB" + std::to_string(idx) + ";" : "SIB?;";
	for (; c; c = c->nextSibling) { if (c->nextSibling == NULL && c->parent != parent) got += "BADPARENT;"; dn_actual(got, c, parent, 0); }
	std::string src_after; dn_src_dump(src_after, source);
	why[0] = 0;
	elementNode *last = parent->child; while (last && last->nextSibling) last = last->nextSibling;
	if (created ? ret != last : ret != NULL) { snprintf(why, sizeof(why), "returned %p, expected %p", (void *)ret, created ? (void *)last : NULL); return 0; }
	if (got != want) { snprintf(why, sizeof(why), "tree \"%.300s\", expected \"%.300s\"", got.c_str(), want.c_str()); return 0; }
	if (src_after != src_before) { snprintf(why, sizeof(why), "source tree changed"); return 0; }
	return 1;
}

extern "C" void run_all_tests_duplicateNode(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("DN_ONLY");
	for (int i = 0; dn_suite[i].test_name != NULL; i++) {
		dn_case_t *test = &dn_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("duplicateNode: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
