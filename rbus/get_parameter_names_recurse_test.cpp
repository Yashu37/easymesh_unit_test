/*
 * TEST RUNNER: get_parameter_names_recurse_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every elementNode and every name string of the element gpntree, the stand-in handle and the *count
 * int (all exact size), so a read or write past any of them is reported by ASan as use-after-poison; the handler's objectName[256] stack array is covered by ASan's stack redzones.
 * PASS = the response message (name, type, access of every listed element, in order), *count and the table-sync callbacks equal the CORRECT behaviour computed here by an
 * independent reference walk. crash_* cases ABORT on the original: they run last and unforked (GPN_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "rbuscore_message.h"

static char why[300];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
struct gpntree { std::vector<elementNode *> nodes; std::vector<char *> strs; };
static rbusError_t dummy_get(rbusHandle_t, rbusProperty_t, rbusGetHandlerOptions_t *) { return RBUS_ERROR_SUCCESS; }
static rbusError_t dummy_set(rbusHandle_t, rbusProperty_t, rbusSetHandlerOptions_t *) { return RBUS_ERROR_SUCCESS; }
static rbusError_t dummy_add(rbusHandle_t, char const *, char const *, uint32_t *) { return RBUS_ERROR_SUCCESS; }
static rbusError_t dummy_rm(rbusHandle_t, char const *) { return RBUS_ERROR_SUCCESS; }
static rbusError_t dummy_ev(rbusHandle_t, rbusEventSubAction_t, const char *, rbusFilter_t, int32_t, bool *) { return RBUS_ERROR_SUCCESS; }

static elementNode *mk(gpntree &t, const std::string &name, const std::string &full, elementNode *parent, rbusElementType_t type)
{
	elementNode *n = (elementNode *)malloc(sizeof(*n) + ROD_GUARD); memset(n, 0, sizeof(*n));
	n->name = mkstr(name); n->fullName = mkstr(full); n->parent = parent; n->type = type;
	pthread_mutex_init(&n->elmMutex, NULL);
	if (parent) { elementNode **l = &parent->child; while (*l) l = &(*l)->nextSibling; *l = n; }
	t.nodes.push_back(n); t.strs.push_back(n->name); t.strs.push_back(n->fullName);
	return n;
}
struct gpnitem { std::string name; int type; int access; };
struct gpnref { std::vector<gpnitem> items; int count; std::vector<std::string> syncs; };
static const rbusElementType_t T_OBJ = (rbusElementType_t)0;
static void walk(elementNode *el, int depth_req, int cur, bool sync, int mode, gpnref &r)
{
	int absd = depth_req < 0 ? -depth_req : depth_req;
	if (depth_req >= 0 || absd == cur) {
		if (mode == 1) r.count++;
		else if (mode == 0) {
			int access = 0;
			if (el->cbTable.getHandler) access |= RBUS_ACCESS_GET;
			if (el->cbTable.setHandler) access |= RBUS_ACCESS_SET;
			if (el->cbTable.tableAddRowHandler) access |= RBUS_ACCESS_ADDROW;
			if (el->cbTable.tableRemoveRowHandler) access |= RBUS_ACCESS_REMOVEROW;
			if (el->cbTable.eventSubHandler) access |= RBUS_ACCESS_SUBSCRIBE;
			if (el->cbTable.methodHandler) access |= RBUS_ACCESS_INVOKE;
			if (el->type == 0 && el->parent && el->parent->type == RBUS_ELEMENT_TYPE_TABLE) access |= RBUS_ACCESS_GET | RBUS_ACCESS_SET;
			std::string nm = el->fullName;
			if (el->type == 0 || el->type == RBUS_ELEMENT_TYPE_TABLE) { nm += "."; if (nm.size() > 255) nm = nm.substr(0, 255); }
			r.items.push_back({nm, (int)el->type, access});
		}
	}
	if (cur < absd) {
		if (sync && el->type == RBUS_ELEMENT_TYPE_TABLE && el->cbTable.tableSyncHandler) r.syncs.push_back(el->fullName);
		for (elementNode *ch = el->child; ch; ch = ch->nextSibling)
			if (!(ch->type == RBUS_ELEMENT_TYPE_TABLE && ch->cbTable.getHandler) && !(el->type == RBUS_ELEMENT_TYPE_TABLE && strcmp(ch->name, "{i}") == 0))
				walk(ch, depth_req, cur + 1, sync, mode, r);
	}
}

static int run(const gpn_case_t *tc, int fork_it)
{
	gpntree t;
	elementNode *dev = mk(t, "Device", "Device", NULL, T_OBJ);
	elementNode *prop = mk(t, "Prop", "Device.Prop", dev, RBUS_ELEMENT_TYPE_PROPERTY); prop->cbTable.getHandler = dummy_get; prop->cbTable.setHandler = dummy_set;
	elementNode *ro = mk(t, "RO", "Device.RO", dev, RBUS_ELEMENT_TYPE_PROPERTY); ro->cbTable.getHandler = dummy_get;
	elementNode *ev = mk(t, "Ev", "Device.Ev", dev, RBUS_ELEMENT_TYPE_EVENT); ev->cbTable.eventSubHandler = dummy_ev;
	elementNode *me = mk(t, "Meth", "Device.Meth", dev, RBUS_ELEMENT_TYPE_METHOD); me->cbTable.methodHandler = (rbusMethodHandler_t)(void *)dummy_get;
	elementNode *obj = mk(t, "Obj", "Device.Obj", dev, T_OBJ);
	elementNode *q = mk(t, "Q", "Device.Obj.Q", obj, RBUS_ELEMENT_TYPE_PROPERTY); q->cbTable.getHandler = dummy_get;
	elementNode *tbl = mk(t, "Tbl", "Device.Tbl", dev, RBUS_ELEMENT_TYPE_TABLE); tbl->cbTable.tableAddRowHandler = dummy_add; tbl->cbTable.tableRemoveRowHandler = dummy_rm; tbl->cbTable.tableSyncHandler = gpp_sync;
	elementNode *row1 = NULL;
	const char *rows[3] = {"1", "2", "{i}"};
	for (int i = 0; i < 3; i++) {
		elementNode *row = mk(t, rows[i], std::string("Device.Tbl.") + rows[i], tbl, T_OBJ); if (i == 0) row1 = row;
		elementNode *p = mk(t, "P", std::string("Device.Tbl.") + rows[i] + ".P", row, RBUS_ELEMENT_TYPE_PROPERTY); p->cbTable.getHandler = dummy_get;
	}
	elementNode *tg = mk(t, "TG", "Device.TG", dev, RBUS_ELEMENT_TYPE_TABLE); tg->cbTable.getHandler = dummy_get;
	if (tc->lpad > 0) {
		std::string base = "Device.L"; std::string full = base + std::string((size_t)tc->lpad - base.size(), 'l');
		mk(t, "LongObj", full, dev, T_OBJ);
		mk(t, "LongProp", full, dev, RBUS_ELEMENT_TYPE_PROPERTY);
	}
	elementNode *starts[7] = {dev, obj, tbl, prop, row1, tg, NULL};
	elementNode *el = starts[tc->start];
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h));
	int *cnt = (int *)malloc(sizeof(int) + ROD_GUARD); *cnt = 0;
	rbusMessage msg = NULL; rbusMessage_Init(&msg);
	gpp_calls.clear();
	int *pc = tc->mode == 1 ? cnt : NULL; rbusMessage rs = tc->mode == 0 ? msg : NULL;
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), true);
	for (char *s : t.strs) gp(s, strlen(s) + 1, true);
	gp(h, sizeof(*h), true); gp(cnt, sizeof(int), true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _get_parameter_names_recurse((rbusHandle_t)h, el, pc, rs, tc->depth, 0, tc->sync != 0); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	_get_parameter_names_recurse((rbusHandle_t)h, el, pc, rs, tc->depth, 0, tc->sync != 0);
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), false);
	for (char *s : t.strs) gp(s, strlen(s) + 1, false);
	gp(h, sizeof(*h), false); gp(cnt, sizeof(int), false);
	/* read the message back */
	std::vector<gpnitem> got;
	if (tc->mode == 0) {
		uint8_t *buf = NULL; uint32_t n = 0; rbusMessage_ToBytes(msg, &buf, &n);
		rbusMessage rd = NULL; rbusMessage_FromBytes(&rd, buf, n);
		for (;;) {
			char const *nm = NULL; int32_t ty = 0, ac = 0;
			if (rbusMessage_GetString(rd, &nm) != RT_OK) break;
			if (rbusMessage_GetInt32(rd, &ty) != RT_OK || rbusMessage_GetInt32(rd, &ac) != RT_OK) break;
			got.push_back({std::string(nm), ty, ac});
		}
	}
	printf("    %zu listed, *count %d, %zu table syncs\n", got.size(), *cnt, gpp_calls.size()); fflush(stdout);
	gpnref r; r.count = 0;
	if (el) walk(el, tc->depth, 0, tc->sync != 0, tc->mode, r);
	if (got.size() != r.items.size()) { snprintf(why, sizeof(why), "%zu elements listed, expected %zu", got.size(), r.items.size()); return 0; }
	for (size_t i = 0; i < got.size(); i++)
		if (got[i].name != r.items[i].name || got[i].type != r.items[i].type || got[i].access != r.items[i].access) { snprintf(why, sizeof(why), "gpnitem %zu: \"%.50s\" type %d access %d, expected \"%.50s\" type %d access %d", i, got[i].name.c_str(), got[i].type, got[i].access, r.items[i].name.c_str(), r.items[i].type, r.items[i].access); return 0; }
	if (tc->mode == 1 && *cnt != r.count) { snprintf(why, sizeof(why), "*count %d, expected %d", *cnt, r.count); return 0; }
	if (gpp_calls.size() != r.syncs.size()) { snprintf(why, sizeof(why), "%zu table syncs, expected %zu", gpp_calls.size(), r.syncs.size()); return 0; }
	for (size_t i = 0; i < r.syncs.size(); i++) if (gpp_calls[i].op != 'S' || gpp_calls[i].name != r.syncs[i]) { snprintf(why, sizeof(why), "sync %zu: \"%.40s\", expected \"%.40s\"", i, gpp_calls[i].name.c_str(), r.syncs[i].c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_get_parameter_names_recurse(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("GPN_ONLY");
	for (int i = 0; gpn_suite[i].test_name != NULL; i++) {
		gpn_case_t *test = &gpn_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_get_parameter_names_recurse: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
