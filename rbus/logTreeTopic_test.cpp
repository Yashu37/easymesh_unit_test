/*
 * TEST RUNNER: logTreeTopic_test
 *
 * Describes every tree as a plain Node (label, route pointer values, children), builds the real rtTreeTopic / rtTreeRoute / rtList structures from it, calls lt_logTreeTopic on the root and compares the
 * lines it logged with the lines the runner computes itself from the Node (pre-order; "<root|fullName> <n1>,<n2> [<ptrs>] (<ptrs>)" cut at 1022 characters; a NULL route entry prints "(nil)", a NULL child is
 * skipped; a NULL topic logs nothing).
 * Poison (here, never in the handler): every rtTreeTopic and every rtTreeRoute is an exact-size heap object with ROD_GUARD bytes behind it inside the same chunk, poisoned from the end of the struct while the
 * function runs, so a read or write behind a topic / route is use-after-poison; every fullName is an exact-size heap string; logLine[1024] is the function's own stack array (ASan redzones).
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". LT_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <string>
#include <vector>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtList.h>
#include <rtRoutingTree.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

struct R { bool nul; void *v; };
struct Node {
	bool isRoot, fullNull, lists;
	std::string full;
	std::vector<R> r1, r2;
	std::vector<Node *> kids;        /* a NULL entry is a NULL child pointer */
	bool hasKids;
};

struct Alloc { std::vector<void *> blocks; std::vector<std::pair<char *, size_t> > poisoned; std::vector<rtList> lists; };

void *objAlloc(Alloc &a, size_t sz)
{
	char *p = (char *)malloc(sz + ROD_GUARD); memset(p, 0, sz + ROD_GUARD);
	a.blocks.push_back(p); a.poisoned.push_back(std::make_pair(p + sz, (size_t)ROD_GUARD)); return p;
}

rtTreeTopic *build(Alloc &a, Node *n, rtTreeTopic *parent)
{
	rtTreeTopic *t = (rtTreeTopic *)objAlloc(a, sizeof(rtTreeTopic));
	t->parent = parent;
	if (!n->fullNull) { t->fullName = (char *)malloc(n->full.size() + 1); memcpy(t->fullName, n->full.c_str(), n->full.size() + 1); a.blocks.push_back(t->fullName); }
	struct { std::vector<R> *rs; rtList *l; } lists[2] = { { &n->r1, &t->routeList }, { &n->r2, &t->routeList2 } };
	for (int k = 0; k < 2; k++) {
		if (!n->lists && lists[k].rs->empty()) continue;
		rtList_Create(lists[k].l); a.lists.push_back(*lists[k].l);
		for (size_t i = 0; i < lists[k].rs->size(); i++) {
			const R &r = (*lists[k].rs)[i];
			if (r.nul) { rtList_PushBack(*lists[k].l, NULL, NULL); continue; }
			rtTreeRoute *tr = (rtTreeRoute *)objAlloc(a, sizeof(rtTreeRoute)); tr->route = r.v;
			rtList_PushBack(*lists[k].l, tr, NULL);
		}
	}
	if (n->hasKids) {
		rtList_Create(&t->childList); a.lists.push_back(t->childList);
		for (size_t i = 0; i < n->kids.size(); i++) rtList_PushBack(t->childList, n->kids[i] ? (void *)build(a, n->kids[i], t) : NULL, NULL);
	}
	return t;
}

std::string ptrs(const std::vector<R> &v)
{
	std::string s;
	for (size_t i = 0; i < v.size(); i++) { char b[40]; if (v[i].nul || v[i].v == NULL) snprintf(b, sizeof b, "(nil)"); else snprintf(b, sizeof b, "0x%lx", (unsigned long)(uintptr_t)v[i].v); s += b; if (i + 1 < v.size()) s += ","; }
	return s;
}
void model(const Node *n, std::vector<std::string> &out)
{
	std::string line = std::string(n->isRoot ? "root" : n->fullNull ? "(null)" : n->full.c_str()) + " " + std::to_string(n->r1.size()) + "," + std::to_string(n->r2.size()) + " [" + ptrs(n->r1) + "] (" + ptrs(n->r2) + ")";
	if (line.size() > 1022) line.resize(1022);
	out.push_back(line);
	for (size_t i = 0; i < n->kids.size(); i++) if (n->kids[i]) model(n->kids[i], out);
}

void addRoutes(std::vector<R> &v, int n, int salt) { for (int i = 0; i < n; i++) { R r; r.nul = false; r.v = (void *)(uintptr_t)(0x1000 + 0x10 * (i + 1) + 0x100000 * salt); v.push_back(r); } }

int run(const lt_case_t *tc)
{
	why[0] = 0; int ok = 1;
	std::vector<Node *> owned; Alloc a;
	auto mk = [&]() { Node *n = new Node(); n->isRoot = false; n->fullNull = false; n->lists = tc->lists != 0; n->hasKids = false; owned.push_back(n); return n; };
	Node *root = NULL; rtTreeTopic *top = NULL, *dummyParent = NULL;
	switch (tc->kind) {
	case 1: root = mk(); root->isRoot = true; root->full = "ignored"; addRoutes(root->r1, tc->n1, 1); addRoutes(root->r2, tc->n2, 2); break;
	case 2: root = mk(); root->full = std::string(tc->namelen, 'N'); addRoutes(root->r1, tc->n1, 1); addRoutes(root->r2, tc->n2, 2); break;
	case 3: root = mk(); root->isRoot = true; root->hasKids = true; for (int i = 0; i < tc->kids; i++) { Node *c = mk(); c->full = "t" + std::to_string(i); addRoutes(c->r1, 1, 3 + i); addRoutes(c->r2, 1, 40 + i); root->kids.push_back(c); } break;
	case 4: { root = mk(); root->isRoot = true; Node *cur = root; for (int i = 0; i < tc->kids; i++) { Node *c = mk(); c->full = "d" + std::to_string(i); addRoutes(c->r1, 1, 3); addRoutes(c->r2, 1, 4); cur->hasKids = true; cur->kids.push_back(c); cur = c; } break; }
	case 10: root = mk(); root->fullNull = true; break;
	case 6: break;
	case 7: root = mk(); root->isRoot = true; addRoutes(root->r1, tc->n1, 1); { R r; r.nul = true; r.v = NULL; root->r1[1] = r; } break;
	case 8: root = mk(); root->isRoot = true; addRoutes(root->r2, tc->n2, 2); { R r; r.nul = true; r.v = NULL; root->r2[1] = r; } break;
	case 9: root = mk(); root->isRoot = true; root->hasKids = true; { Node *c = mk(); c->full = "kid0"; root->kids.push_back(c); root->kids.push_back(NULL); Node *d = mk(); d->full = "kid2"; root->kids.push_back(d); } break;
	}
	if (root) {
		bool needParent = !root->isRoot;
		if (needParent) dummyParent = (rtTreeTopic *)objAlloc(a, sizeof(rtTreeTopic));
		top = build(a, root, needParent ? dummyParent : NULL);
	}
	std::vector<std::string> want; if (root) model(root, want);
	lt_lines.clear();

	for (size_t i = 0; i < a.poisoned.size(); i++) __asan_poison_memory_region(a.poisoned[i].first, a.poisoned[i].second);
	lt_logTreeTopic(top, 0);
	for (size_t i = 0; i < a.poisoned.size(); i++) __asan_unpoison_memory_region(a.poisoned[i].first, a.poisoned[i].second);

	CHECK(lt_lines.size() == want.size(), (std::string("logged ") + std::to_string(lt_lines.size()) + " lines, expected " + std::to_string(want.size())).c_str());
	for (size_t i = 0; i < want.size() && i < lt_lines.size(); i++) {
		CHECK(lt_lines[i].size() <= 1022, "a logged line is longer than 1022 characters");
		CHECK(lt_lines[i] == want[i], ("line " + std::to_string(i) + " differs: got '" + lt_lines[i].substr(0, 90) + "' expected '" + want[i].substr(0, 90) + "'").c_str());
	}
	printf("    lines=%zu first='%.60s'%s\n", lt_lines.size(), lt_lines.empty() ? "" : lt_lines[0].c_str(), lt_lines.empty() ? "" : (lt_lines[0].size() > 60 ? "..." : "")); fflush(stdout);

	for (size_t i = 0; i < a.lists.size(); i++) rtList_Destroy(a.lists[i], NULL);
	for (size_t i = 0; i < a.blocks.size(); i++) free(a.blocks[i]);
	for (size_t i = 0; i < owned.size(); i++) delete owned[i];
	return ok;
}
}

extern "C" void run_all_tests_logTreeTopic(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("LT_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; lt_suite[i].test_name != NULL; i++) {
		lt_case_t *test = &lt_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFSIGNALED(st) || (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED (child status %d) =====\n", test->test_name, WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st)); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("logTreeTopic: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
