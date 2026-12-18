/*
 * TEST RUNNER: get_recursive_wildcard_handler_internal_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the parameterName string, the requesting-component string, the stand-in handle, the *pCount
 * int and every elementNode / name string of the element wcdtree (all exact size), so a read or write past any of them is reported by ASan as use-after-poison; the handler's
 * instanceName[256] / wildcardName[256] stack arrays are covered by ASan's stack redzones (a read of instanceName[-1] is a stack-buffer-underflow). PASS = the lookups
 * (name, syncTables), the callbacks (op, name, component), the result, *pCount and the length of the properties list equal the CORRECT behaviour computed here by an independent
 * reference of the whole algorithm. crash_* cases ABORT on the original: they run last and unforked (WCD_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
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
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
struct wcdtree { std::vector<elementNode *> nodes; std::vector<char *> strs; };
static elementNode *mknode(wcdtree &t, const char *name, const std::string &full, elementNode *parent, rbusElementType_t type, rbusGetHandler_t get = NULL)
{
	elementNode *n = (elementNode *)malloc(sizeof(*n) + ROD_GUARD); memset(n, 0, sizeof(*n));
	n->name = mkstr(name); n->fullName = mkstr(full); n->parent = parent; n->type = type; n->cbTable.getHandler = get;
	pthread_mutex_init(&n->elmMutex, NULL);
	if (parent) { elementNode **l = &parent->child; while (*l) l = &(*l)->nextSibling; *l = n; }
	t.nodes.push_back(n); t.strs.push_back(n->name); t.strs.push_back(n->fullName);
	wcd_map.push_back(std::make_pair(full, n));
	return n;
}
static const rbusElementType_t T_OBJ = (rbusElementType_t)0;

/* reference of the CORRECT behaviour */
static std::string conv(const char *preg, const char *pinst)
{
	std::string out; auto put = [&](char c) { if (out.size() < 255) out.push_back(c); };
	while (*preg != 0 && *pinst != 0) {
		const char *p0 = preg, *q0 = pinst;
		while (*preg != 0 && *preg == *pinst) { put(*preg); preg++; pinst++; }
		if (*preg == '{') { while (*pinst && *pinst != '.') put(*pinst++); while (*preg && *preg != '.') preg++; }
		if (*pinst == 0) { while (*preg) put(*preg++); }
		if (preg == p0 && pinst == q0) break;
	}
	return out;
}
struct wcdref { std::vector<gpp_call_t> calls; std::vector<std::pair<std::string, int> > lookups; int count; };
static void walk_partial(elementNode *node, const char *query, const char *comp, wcdref &r)
{
	if (!node) return;
	if (node->type == RBUS_ELEMENT_TYPE_TABLE && node->cbTable.tableSyncHandler) r.calls.push_back({'S', node->fullName, ""});
	for (elementNode *ch = node->child; ch; ch = ch->nextSibling) {
		if (ch->type != RBUS_ELEMENT_TYPE_TABLE && ch->cbTable.getHandler) {
			bool okh = ch->cbTable.getHandler == gpp_prop_ok;
			r.calls.push_back({okh ? 'P' : 'F', query ? conv(ch->fullName, query) : std::string(ch->fullName), comp});
			if (okh) r.count++;
		}
		else if (ch->child && !(ch->parent->type == RBUS_ELEMENT_TYPE_TABLE && strcmp(ch->name, "{i}") == 0 && ch->cbTable.getHandler == NULL)) walk_partial(ch, query, comp, r);
	}
}
static elementNode *lookup(const std::string &name, bool sync, wcdref &r)
{
	r.lookups.push_back(std::make_pair(name, (int)sync));
	std::string path; char *sp = NULL; char *dup = strdup(name.c_str());
	for (char *t = strtok_r(dup, ".", &sp); t; t = strtok_r(NULL, ".", &sp)) { if (!path.empty()) path += "."; path += t; }
	free(dup);
	if (path.empty()) return NULL;
	for (auto &e : wcd_map) if (e.first == path) return e.second;
	return NULL;
}
static int ref_wild(const std::string &param, bool sync, const char *comp, wcdref &r)
{
	std::string inst = param.size() > 255 ? param.substr(0, 255) : param;
	int result = RBUS_ERROR_SUCCESS;
	if (inst.size() >= 2 && inst[inst.size() - 1] == '*' && inst[inst.size() - 2] == '.') inst.pop_back();
	size_t star = inst.find('*');
	if (star != std::string::npos) {
		std::string tail = inst.substr(star + 1); inst = inst.substr(0, star);
		elementNode *el = lookup(inst, sync, r);
		if (!el) return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
		if (el->type != RBUS_ELEMENT_TYPE_TABLE) return RBUS_ERROR_ACCESS_NOT_ALLOWED;
		if (el->cbTable.tableSyncHandler) r.calls.push_back({'S', el->fullName, ""});
		for (elementNode *ch = el->child; ch; ch = ch->nextSibling) {
			if (strcmp(ch->name, "{i}") != 0) {
				std::string wn = inst + ch->name + tail; if (wn.size() > 255) wn = wn.substr(0, 255);
				result = ref_wild(wn, false, comp, r);
				if (result != RBUS_ERROR_SUCCESS) break;
			}
		}
	}
	else if (!inst.empty() && inst[inst.size() - 1] == '.') {
		elementNode *el = lookup(inst, sync, r);
		if (el) walk_partial(el, strstr(el->fullName, "{i}") ? param.c_str() : NULL, comp, r);
		else result = RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
	}
	else {
		elementNode *ch = lookup(inst, false, r);
		if (!ch) return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
		if (ch->type != RBUS_ELEMENT_TYPE_TABLE && ch->cbTable.getHandler) {
			bool okh = ch->cbTable.getHandler == gpp_prop_ok;
			r.calls.push_back({okh ? 'P' : 'F', inst, comp});
			if (okh) { r.count++; return RBUS_ERROR_SUCCESS; }
			return (int)5;
		}
	}
	return result;
}

static int run(const wcd_case_t *tc, int fork_it)
{
	wcdtree t; wcd_map.clear();
	elementNode *root = (elementNode *)malloc(sizeof(*root) + ROD_GUARD); memset(root, 0, sizeof(*root)); pthread_mutex_init(&root->elmMutex, NULL);
	root->name = mkstr(""); root->fullName = mkstr(""); t.nodes.push_back(root); t.strs.push_back(root->name); t.strs.push_back(root->fullName);
	elementNode *dev = mknode(t, "Device", "Device", root, T_OBJ);
	mknode(t, "Prop", "Device.Prop", dev, RBUS_ELEMENT_TYPE_PROPERTY, gpp_prop_ok);
	mknode(t, "NoH", "Device.NoH", dev, RBUS_ELEMENT_TYPE_PROPERTY);
	mknode(t, "Fail", "Device.Fail", dev, RBUS_ELEMENT_TYPE_PROPERTY, gpp_prop_fail);
	elementNode *obj = mknode(t, "Obj", "Device.Obj", dev, T_OBJ);
	mknode(t, "Q", "Device.Obj.Q", obj, RBUS_ELEMENT_TYPE_PROPERTY, gpp_prop_ok);
	elementNode *tbl = mknode(t, "Tbl", "Device.Tbl", dev, RBUS_ELEMENT_TYPE_TABLE); tbl->cbTable.tableSyncHandler = gpp_sync;
	const char *rows[3] = {"1", "2", "{i}"};
	for (int i = 0; i < 3; i++) {
		elementNode *row = mknode(t, rows[i], std::string("Device.Tbl.") + rows[i], tbl, T_OBJ);
		mknode(t, "P", std::string("Device.Tbl.") + rows[i] + ".P", row, RBUS_ELEMENT_TYPE_PROPERTY, gpp_prop_ok);
	}
	std::string param = std::string(tc->pre) + std::string((size_t)tc->pad, 'x') + tc->post;
	char *pname = tc->kind == 3 ? NULL : mkstr(param);
	char *comp = mkstr("compX");
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->elementRoot = root;
	int *cnt = (int *)malloc(sizeof(int) + ROD_GUARD); *cnt = 0;
	rbusProperty_t props; rbusProperty_Init(&props, "root", NULL);
	gpp_calls.clear(); wcd_lookups.clear(); gpp_tbl_props = 0; gpp_tbl_rc = 0;
	rbusHandle_t hnd = tc->kind == 2 ? NULL : (rbusHandle_t)h; int *pcnt = tc->kind == 1 ? NULL : cnt;
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), true);
	for (char *s : t.strs) gp(s, strlen(s) + 1, true);
	if (pname) gp(pname, strlen(pname) + 1, true); gp(comp, strlen(comp) + 1, true); gp(h, sizeof(*h), true); gp(cnt, sizeof(int), true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _get_recursive_wildcard_handler_internal(hnd, pname, comp, props, pcnt, true); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = _get_recursive_wildcard_handler_internal(hnd, pname, comp, props, pcnt, true);
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), false);
	for (char *s : t.strs) gp(s, strlen(s) + 1, false);
	if (pname) gp(pname, strlen(pname) + 1, false); gp(comp, strlen(comp) + 1, false); gp(h, sizeof(*h), false); gp(cnt, sizeof(int), false);
	printf("    result %d, %zu lookups, %zu callbacks, *pCount %d\n", (int)ret, wcd_lookups.size(), gpp_calls.size(), *cnt); fflush(stdout);
	wcdref r; r.count = 0; int want_ret;
	if (tc->kind != 0) want_ret = RBUS_ERROR_INVALID_INPUT; else want_ret = ref_wild(param, true, comp, r);
	if ((int)ret != want_ret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, want_ret); return 0; }
	if (wcd_lookups.size() != r.lookups.size()) { snprintf(why, sizeof(why), "%zu lookups, expected %zu", wcd_lookups.size(), r.lookups.size()); return 0; }
	for (size_t i = 0; i < r.lookups.size(); i++)
		if (wcd_lookups[i] != r.lookups[i]) { snprintf(why, sizeof(why), "lookup %zu: \"%.40s\" sync %d, expected \"%.40s\" sync %d", i, wcd_lookups[i].first.c_str(), wcd_lookups[i].second, r.lookups[i].first.c_str(), r.lookups[i].second); return 0; }
	if (gpp_calls.size() != r.calls.size()) { snprintf(why, sizeof(why), "%zu callbacks, expected %zu", gpp_calls.size(), r.calls.size()); return 0; }
	for (size_t i = 0; i < r.calls.size(); i++) {
		const gpp_call_t &a = gpp_calls[i], &w = r.calls[i];
		if (a.op != w.op || a.name != w.name || a.comp != w.comp) { snprintf(why, sizeof(why), "callback %zu: %c \"%.50s\", expected %c \"%.50s\"", i, a.op, a.name.c_str(), w.op, w.name.c_str()); return 0; }
	}
	if (*cnt != r.count || (int)rbusProperty_Count(props) - 1 != r.count) { snprintf(why, sizeof(why), "*pCount %d, list %d, expected %d", *cnt, (int)rbusProperty_Count(props) - 1, r.count); return 0; }
	return 1;
}

extern "C" void run_all_tests_get_recursive_wildcard_handler_internal(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("WCD_ONLY");
	for (int i = 0; wcd_suite[i].test_name != NULL; i++) {
		wcd_case_t *test = &wcd_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_get_recursive_wildcard_handler_internal: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
