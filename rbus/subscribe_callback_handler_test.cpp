/*
 * TEST RUNNER: subscribe_callback_handler_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind every elementNode and name string of the element tree, the stand-in handle, the component
 * name string, the method string, the response pointer cell, and - behind the end of the request message data (the buffer returned by rbusMessage_ToBytes) - the unused tail of
 * the msgpack buffer, so a read past any of them (a message item read beyond the end, strlen past a name) is reported by ASan as use-after-poison; the handler's fullName[256] /
 * row_instance[256] stack arrays are covered by ASan's stack redzones. PASS = the response message bytes and the recorded stand-in calls (subscribeHandlerImpl, wildcard,
 * table request, getHandler) equal the CORRECT behaviour built here by an independent reference with the same real rbus message calls. crash_* cases ABORT on the original: they
 * run last and unforked (SSC_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include "rbuscore_message.h"
#include "rbuscore_types.h"

extern "C" void rbusFilter_AppendToMessage(rbusFilter_t filter, rbusMessage msg);
extern "C" void rbusEventData_appendToMessage(rbusEvent_t* event, rbusFilter_t filter, uint32_t interval, uint32_t duration, int32_t componentId, rbusMessage msg);
static char why[400];
static void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
static char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
struct ssctree { std::vector<elementNode *> nodes; std::vector<char *> strs; };
static elementNode *sscmk(ssctree &t, const char *name, const std::string &full, elementNode *parent, rbusElementType_t type, rbusGetHandler_t get)
{
	elementNode *n = (elementNode *)malloc(sizeof(*n) + ROD_GUARD); memset(n, 0, sizeof(*n));
	n->name = mkstr(name); n->fullName = mkstr(full); n->parent = parent; n->type = type; n->cbTable.getHandler = get;
	pthread_mutex_init(&n->elmMutex, NULL);
	if (parent) { elementNode **l = &parent->child; while (*l) l = &(*l)->nextSibling; *l = n; }
	t.nodes.push_back(n); t.strs.push_back(n->name); t.strs.push_back(n->fullName);
	return n;
}
static std::string sscbytes(rbusMessage m) { uint8_t *b = NULL; uint32_t n = 0; rbusMessage_ToBytes(m, &b, &n); return std::string((char *)b, n); }
static std::string ssccut(const std::string &s) { return s.size() > 255 ? s.substr(0, 255) : s; }

static int run(const ssc_case_t *tc, int fork_it)
{
	ssctree t; ssc_map.clear();
	elementNode *root = (elementNode *)malloc(sizeof(*root) + ROD_GUARD); memset(root, 0, sizeof(*root)); pthread_mutex_init(&root->elmMutex, NULL);
	root->name = mkstr(""); root->fullName = mkstr(""); t.nodes.push_back(root); t.strs.push_back(root->name); t.strs.push_back(root->fullName);
	elementNode *dev = sscmk(t, "Device", "Device", root, (rbusElementType_t)0, NULL);
	elementNode *prop = sscmk(t, "Prop", "Device.Prop", dev, RBUS_ELEMENT_TYPE_PROPERTY, ssc_get);
	elementNode *noget = sscmk(t, "NoGet", "Device.NoGet", dev, RBUS_ELEMENT_TYPE_PROPERTY, NULL);
	elementNode *obj = sscmk(t, "Obj", "Device.Obj", dev, (rbusElementType_t)0, NULL);
	elementNode *tbl = sscmk(t, "Tbl", "Device.Tbl", dev, RBUS_ELEMENT_TYPE_TABLE, NULL);
	elementNode *tmpl = sscmk(t, "{i}", "Device.Tbl.{i}", tbl, (rbusElementType_t)0, NULL);
	elementNode *pt = sscmk(t, "P", "Device.Tbl.{i}.P", tmpl, RBUS_ELEMENT_TYPE_PROPERTY, ssc_get);
	ssc_map.push_back(std::make_pair(std::string("Device.Prop"), prop)); ssc_map.push_back(std::make_pair(std::string("Device.NoGet"), noget));
	ssc_map.push_back(std::make_pair(std::string("Device.Obj"), obj)); ssc_map.push_back(std::make_pair(std::string("Device.Tbl"), tbl));
	ssc_map.push_back(std::make_pair(std::string("Device.Tbl.*.P"), pt));
	std::string event = std::string(tc->event) + std::string((size_t)tc->epad, 'x') + (tc->epad ? "." : "");
	if (tc->epad) ssc_map.push_back(std::make_pair(event.substr(0, event.size() - 1), tbl));
	const char *sender = "sender.1";
	/* the request */
	rbusFilter_t F = NULL;
	if (tc->hasFilter) { rbusValue_t v; rbusValue_Init(&v); rbusValue_SetInt32(v, 5); rbusFilter_InitRelation(&F, RBUS_FILTER_OPERATOR_GREATER_THAN, v); rbusValue_Release(v); }
	rbusMessage rq0 = NULL; rbusMessage_Init(&rq0);
	if (tc->bad != 1) rbusMessage_SetString(rq0, event.c_str());
	if (tc->bad == 0) {
		rbusMessage_SetString(rq0, sender); rbusMessage_SetInt32(rq0, tc->has_payload ? 1 : 0);
		if (tc->has_payload == 1) {
			rbusMessage pl = NULL; rbusMessage_Init(&pl);
			rbusMessage_SetInt32(pl, tc->comp); rbusMessage_SetInt32(pl, tc->interval); rbusMessage_SetInt32(pl, tc->duration); rbusMessage_SetInt32(pl, tc->hasFilter ? 1 : 0);
			if (tc->hasFilter) rbusFilter_AppendToMessage(F, pl);
			rbusMessage_SetMessage(rq0, pl); rbusMessage_Release(pl);
		}
		rbusMessage_SetInt32(rq0, tc->publish); rbusMessage_SetInt32(rq0, tc->raw);
	}
	uint8_t *rb = NULL; uint32_t rn = 0; rbusMessage_ToBytes(rq0, &rb, &rn);
	rbusMessage req = NULL; rbusMessage_FromBytes(&req, rb, rn);
	uint8_t *qb = NULL; uint32_t qn = 0; rbusMessage_ToBytes(req, &qb, &qn);
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->elementRoot = root; h->componentName = mkstr("compX");
	char *method = mkstr(tc->method == 0 ? METHOD_SUBSCRIBE : METHOD_UNSUBSCRIBE);
	rbusMessage *rcell = (rbusMessage *)malloc(sizeof(rbusMessage) + ROD_GUARD); *rcell = NULL;
	ssc_calls.clear(); ssc_impl_rc = tc->impl_rc; ssc_rows = tc->rows; ssc_wc_count = tc->wc_count; ssc_gh = tc->gh; ssc_subid = tc->subid;
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; rbusMessage rqa = tc->nulls == 2 ? NULL : req;
	rbusMessage *rsp = tc->nulls == 3 ? NULL : rcell; const char *mth = tc->nulls == 4 ? NULL : method;
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), true);
	for (char *s : t.strs) gp(s, strlen(s) + 1, true);
	gp(h, sizeof(*h), true); gp(h->componentName, strlen(h->componentName) + 1, true); gp(method, strlen(method) + 1, true); gp(rcell, sizeof(rbusMessage), true);
	size_t tail = qn < 8000 ? 8192 - qn : 0; if (tail > ROD_GUARD) tail = ROD_GUARD;
	if (tail) __asan_poison_memory_region(qb + qn, tail);
	__asan_unpoison_memory_region(rcell, sizeof(rbusMessage));   /* the handler writes *response */
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { _subscribe_callback_handler(hnd, rqa, rsp, mth); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	_subscribe_callback_handler(hnd, rqa, rsp, mth);
	for (elementNode *n : t.nodes) gp(n, sizeof(*n), false);
	for (char *s : t.strs) gp(s, strlen(s) + 1, false);
	gp(h, sizeof(*h), false); gp(h->componentName, strlen(h->componentName) + 1, false); gp(method, strlen(method) + 1, false);
	if (tail) __asan_unpoison_memory_region(qb + qn, tail);
	std::string got = (tc->nulls == 3 || *rcell == NULL) ? std::string() : sscbytes(*rcell);
	printf("    response %zu bytes, %zu stand-in calls\n", got.size(), ssc_calls.size()); fflush(stdout);
	if (tc->nulls == 3) return 1;   /* a NULL response pointer: nothing to compare, it must only not be touched */

	/* reference */
	rbusMessage ex = NULL; rbusMessage_Init(&ex);
	std::vector<ssc_call_t> want;
	if (tc->nulls == 1 || tc->nulls == 2 || tc->nulls == 4) rbusMessage_SetInt32(ex, RBUSCORE_ERROR_INVALID_PARAM);
	else if (tc->bad == 0) {
		elementNode *el = NULL; std::string path; { char *sp = NULL; char *d = strdup(event.c_str()); for (char *tk = strtok_r(d, ".", &sp); tk; tk = strtok_r(NULL, ".", &sp)) { if (!path.empty()) path += "."; path += tk; } free(d); }
		for (auto &e : ssc_map) if (e.first == path) el = e.second;
		int ret = RBUS_ERROR_SUCCESS;
		if (!el) ret = RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
		else if (el->type == RBUS_ELEMENT_TYPE_TABLE && event[event.size() - 1] != '.') ret = RBUS_ERROR_INVALID_EVENT;
		int added = tc->method == 0 ? 1 : 0; unsigned subid = 0;
		int32_t comp = tc->has_payload == 1 ? tc->comp : 0, interval = tc->has_payload == 1 ? tc->interval : 0, duration = tc->has_payload == 1 ? tc->duration : 0;
		bool hf = tc->has_payload == 1 && tc->hasFilter;
		if (ret == RBUS_ERROR_SUCCESS) {
			want.push_back({'I', event, std::string(sender) + "|" + std::to_string(added) + "|" + el->fullName + "|" + std::to_string(comp) + "|" + std::to_string(interval) + "|" + std::to_string(duration) + "|" + (hf ? "F" : "-") + "|" + std::to_string(tc->raw)});
			ret = tc->impl_rc; subid = tc->subid;
		}
		rbusMessage_SetInt32(ex, ret);
		if (tc->publish && ret == RBUS_ERROR_SUCCESS) {
			rbusEvent_t ev; memset(&ev, 0, sizeof(ev)); rbusObject_t data = NULL; rbusProperty_t tp = NULL; rbusError_t err = RBUS_ERROR_SUCCESS; rbusObject_Init(&data, NULL);
			if (event.find('*') != std::string::npos) {
				want.push_back({'W', event, "initialValue"});
				rbusProperty_Init(&tp, "numberOfEntries", NULL); rbusProperty_SetInt32(tp, tc->wc_count); rbusObject_SetProperty(data, tp);
			}
			else if (el->type == RBUS_ELEMENT_TYPE_TABLE) {
				want.push_back({'T', event, "-1,1"});
				rbusProperty_Init(&tp, "numberOfEntries", NULL); rbusProperty_SetInt32(tp, tc->rows);
				for (int i = 0; i < tc->rows; i++) rbusProperty_AppendString(tp, ("path" + std::to_string(i + 1)).c_str(), ssccut(event + std::to_string(i + 1) + ".").c_str());
				rbusObject_SetProperty(data, tp);
			}
			else if (el->cbTable.getHandler) {
				want.push_back({'G', event, "compX"});
				rbusProperty_Init(&tp, event.c_str(), NULL);
				if (tc->gh == 0) { rbusValue_t v; rbusValue_Init(&v); rbusValue_SetInt32(v, 42); rbusObject_SetValue(data, "initialValue", v); }
				if (tc->gh == 2) err = (rbusError_t)5;
			}
			else { err = RBUS_ERROR_INVALID_OPERATION; rbusMessage_SetInt32(ex, 0); }
			if (err == RBUS_ERROR_SUCCESS) {
				ev.name = event.c_str(); ev.type = RBUS_EVENT_INITIAL_VALUE; ev.data = data;
				rbusMessage_SetInt32(ex, 1); rbusEventData_appendToMessage(&ev, hf ? F : NULL, (uint32_t)interval, (uint32_t)duration, comp, ex);
			}
		}
		rbusMessage_SetInt32(ex, (int32_t)subid);
	}
	std::string exp = sscbytes(ex);
	if (ssc_calls.size() != want.size()) { snprintf(why, sizeof(why), "%zu stand-in calls, expected %zu", ssc_calls.size(), want.size()); return 0; }
	for (size_t i = 0; i < want.size(); i++)
		if (ssc_calls[i].op != want[i].op || ssc_calls[i].a != want[i].a || ssc_calls[i].b != want[i].b) { snprintf(why, sizeof(why), "call %zu: %c \"%.40s\" \"%.60s\", expected %c \"%.40s\" \"%.60s\"", i, ssc_calls[i].op, ssc_calls[i].a.c_str(), ssc_calls[i].b.c_str(), want[i].op, want[i].a.c_str(), want[i].b.c_str()); return 0; }
	if (got != exp) { snprintf(why, sizeof(why), "response is %zu bytes, expected %zu bytes (%s)", got.size(), exp.size(), got.size() == exp.size() ? "same length, different content" : "different length"); return 0; }
	return 1;
}

extern "C" void run_all_tests_subscribe_callback_handler(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("SSC_ONLY");
	for (int i = 0; ssc_suite[i].test_name != NULL; i++) {
		ssc_case_t *test = &ssc_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("_subscribe_callback_handler: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
