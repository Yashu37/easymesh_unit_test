/*
 * TEST RUNNER: get_recursive_partialpath_handler_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every elementNode (root, children, grandchildren), behind every registered-name string,
 * behind the query string, the requesting-component string, the stand-in handle and the *pCount int (all exact size), so a read or write past any of them is reported
 * by ASan as use-after-poison; the handler's instanceName[256] / partialPath[256] stack arrays are covered by ASan's stack redzones (the converted-name overflow is a
 * stack-buffer-overflow). PASS = the recorded callbacks (op, name, requesting component), *pCount and the length of the properties list equal the CORRECT behaviour computed
 * here by an independent bounded reference of the gpptree walk. crash_* cases ABORT on the original: they run last and unforked (GPP_ONLY=<name> runs one case, FORK_CRASH=1 forks
 * each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

std::vector<gpp_call_t> gpp_calls;
int gpp_tbl_props = 0, gpp_tbl_rc = 0;
static char why[300];

static const char *compstr(rbusGetHandlerOptions_t *o) { return o->requestingComponent ? o->requestingComponent : "(null)"; }
extern "C" rbusError_t gpp_table_get(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o)
{
	(void)h; gpp_calls.push_back({'T', std::string(rbusProperty_GetName(p)), compstr(o)});
	if (gpp_tbl_rc) return (rbusError_t)gpp_tbl_rc;
	for (int k = 0; k < gpp_tbl_props; k++) { rbusProperty_t q; char nm[16]; snprintf(nm, sizeof nm, "tp%d", k); rbusProperty_Init(&q, nm, NULL); rbusProperty_Append(p, q); rbusProperty_Release(q); }
	return RBUS_ERROR_SUCCESS;
}
extern "C" rbusError_t gpp_prop_ok(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o) { (void)h; gpp_calls.push_back({'P', std::string(rbusProperty_GetName(p)), compstr(o)}); return RBUS_ERROR_SUCCESS; }
extern "C" rbusError_t gpp_prop_fail(rbusHandle_t h, rbusProperty_t p, rbusGetHandlerOptions_t *o) { (void)h; gpp_calls.push_back({'F', std::string(rbusProperty_GetName(p)), compstr(o)}); return (rbusError_t)5; }
extern "C" rbusError_t gpp_sync(rbusHandle_t h, char const *tableName) { (void)h; gpp_calls.push_back({'S', std::string(tableName), ""}); return RBUS_ERROR_SUCCESS; }

static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
struct gpptree { std::vector<elementNode *> nodes; std::vector<char *> strs; };
static elementNode *mknode(gpptree &t, const std::string &name, const std::string &full, elementNode *parent, rbusElementType_t type)
{
	elementNode *n = (elementNode *)malloc(sizeof(*n) + ROD_GUARD); memset(n, 0, sizeof(*n));
	n->name = mkstr(name); n->fullName = mkstr(full); n->parent = parent; n->type = type;
	pthread_mutex_init(&n->elmMutex, NULL);
	t.nodes.push_back(n); t.strs.push_back(n->name); t.strs.push_back(n->fullName);
	return n;
}
static void poison_tree(gpptree &t, bool on)
{
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), on);
	for (char *s : t.strs) gp(s, strlen(s) + 1, on);
}

/* reference: the conversion of the original, but bounded to 255 characters and stopping when it makes no progress */
static std::string conv(const char *preg, const char *pinst)
{
	std::string out;
	auto put = [&](char c) { if (out.size() < 255) out.push_back(c); };
	while (*preg != 0 && *pinst != 0) {
		const char *p0 = preg, *q0 = pinst;
		while (*preg != 0 && *preg == *pinst) { put(*preg); preg++; pinst++; }
		if (*preg == '{') { while (*pinst && *pinst != '.') put(*pinst++); while (*preg && *preg != '.') preg++; }
		if (*pinst == 0) { while (*preg) put(*preg++); }
		if (preg == p0 && pinst == q0) break;
	}
	return out;
}
static std::string cut(const std::string &s, size_t n) { return s.size() > n ? s.substr(0, n) : s; }

struct gppref { std::vector<gpp_call_t> calls; int count; };
static void walk(elementNode *node, const char *query, const char *comp, gppref &r)
{
	if (!node) return;
	std::string c = comp ? comp : "(null)";
	if (node->type == RBUS_ELEMENT_TYPE_TABLE) {
		if (node->cbTable.getHandler) {
			std::string pp = cut((query ? conv(node->fullName, query) : std::string(node->fullName)) + ".", 254);
			r.calls.push_back({'T', pp, c});
			if (gpp_tbl_rc == 0 && gpp_tbl_props > 0) r.count += gpp_tbl_props;
			return;
		}
		else if (node->cbTable.tableSyncHandler) r.calls.push_back({'S', node->fullName, ""});
	}
	for (elementNode *ch = node->child; ch; ch = ch->nextSibling) {
		if (ch->type != RBUS_ELEMENT_TYPE_TABLE && ch->cbTable.getHandler) {
			bool okh = ch->cbTable.getHandler == gpp_prop_ok;
			r.calls.push_back({okh ? 'P' : 'F', query ? conv(ch->fullName, query) : std::string(ch->fullName), c});
			if (okh) r.count++;
		}
		else if (ch->child && !(ch->parent->type == RBUS_ELEMENT_TYPE_TABLE && strcmp(ch->name, "{i}") == 0 && ch->cbTable.getHandler == NULL)) walk(ch, query, comp, r);
	}
}

static int run(const gpp_case_t *tc, int fork_it)
{
	gpptree t;
	std::string nfull = tc->ntype == 0 ? "Device.T.{i}" : "Device.T.{i}.Tbl" + std::string((size_t)tc->npad, 'b');
	elementNode *root = tc->ntype == 3 ? NULL : mknode(t, "n", nfull, NULL, (tc->ntype == 0) ? (rbusElementType_t)0 : RBUS_ELEMENT_TYPE_TABLE);
	if (root) {
		if (tc->ntype == 1) root->cbTable.getHandler = gpp_table_get;
		if (tc->ntype == 2) root->cbTable.tableSyncHandler = gpp_sync;
		elementNode **link = &root->child;
		for (int i = 0; i < 3; i++) {
			const gpp_child_t &g = tc->ch[i]; elementNode *c = NULL;
			if (g.kind == 0) continue;
			if (g.kind <= 3) { c = mknode(t, "Prop", "Device.T.{i}.Prop" + std::string((size_t)g.pad, 'c'), root, RBUS_ELEMENT_TYPE_PROPERTY);
				c->cbTable.getHandler = g.kind == 1 ? gpp_prop_ok : (g.kind == 2 ? gpp_prop_fail : NULL); }
			else if (g.kind == 4) { c = mknode(t, "Obj", "Device.T.{i}.Obj" + std::string((size_t)g.pad, 'c'), root, (rbusElementType_t)0);
				elementNode *gc = mknode(t, "Prop", "Device.T.{i}.Obj.Prop", c, RBUS_ELEMENT_TYPE_PROPERTY); gc->cbTable.getHandler = gpp_prop_ok; c->child = gc; }
			else { c = mknode(t, "{i}", "Device.T.{i}.Tbl.{i}", root, (rbusElementType_t)0);
				elementNode *gc = mknode(t, "P", "Device.T.{i}.Tbl.{i}.P", c, RBUS_ELEMENT_TYPE_PROPERTY); gc->cbTable.getHandler = gpp_prop_ok; c->child = gc; }
			*link = c; link = &c->nextSibling;
		}
	}
	std::string q = tc->qpad < 0 ? std::string() : "Device.T." + std::string((size_t)tc->qpad, 'a') + ".";
	char *query = tc->qpad < 0 ? NULL : mkstr(q);
	char *comp = mkstr("compX");
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h));
	int *cnt = (int *)malloc(sizeof(int) + ROD_GUARD); *cnt = 0;
	rbusProperty_t props; rbusProperty_Init(&props, "root", NULL);
	gpp_calls.clear(); gpp_tbl_props = tc->tbl_props; gpp_tbl_rc = tc->tbl_rc;
	int *pcnt = tc->kind == 1 ? NULL : cnt;
	poison_tree(t, true); if (query) gp(query, strlen(query) + 1, true); gp(comp, strlen(comp) + 1, true); gp(h, sizeof(*h), true); gp(cnt, sizeof(int), true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _get_recursive_partialpath_handler(root, query, (rbusHandle_t)h, comp, props, pcnt, 0); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	_get_recursive_partialpath_handler(root, query, (rbusHandle_t)h, comp, props, pcnt, 0);
	poison_tree(t, false); if (query) gp(query, strlen(query) + 1, false); gp(comp, strlen(comp) + 1, false); gp(h, sizeof(*h), false); gp(cnt, sizeof(int), false);
	printf("    %zu callbacks, *pCount %d, list %u\n", gpp_calls.size(), *cnt, rbusProperty_Count(props) - 1); fflush(stdout);
	gppref r; r.count = 0;
	if (tc->kind == 0) walk(root, query, comp, r);
	if (gpp_calls.size() != r.calls.size()) { snprintf(why, sizeof(why), "%zu callbacks, expected %zu", gpp_calls.size(), r.calls.size()); return 0; }
	for (size_t i = 0; i < r.calls.size(); i++) {
		const gpp_call_t &a = gpp_calls[i], &w = r.calls[i];
		if (a.op != w.op || a.name != w.name || a.comp != w.comp) { snprintf(why, sizeof(why), "callback %zu: %c \"%.50s\" (len %zu), expected %c \"%.50s\" (len %zu)", i, a.op, a.name.c_str(), a.name.size(), w.op, w.name.c_str(), w.name.size()); return 0; }
	}
	if (*cnt != r.count || (int)rbusProperty_Count(props) - 1 != r.count) { snprintf(why, sizeof(why), "*pCount %d, list %d, expected %d", *cnt, (int)rbusProperty_Count(props) - 1, r.count); return 0; }
	return 1;
}

extern "C" void run_all_tests_get_recursive_partialpath_handler(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("GPP_ONLY");
	for (int i = 0; gpp_suite[i].test_name != NULL; i++) {
		gpp_case_t *test = &gpp_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_get_recursive_partialpath_handler: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
