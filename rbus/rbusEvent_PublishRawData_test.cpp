/*
 * TEST RUNNER: rbusEvent_PublishRawData_test
 *
 * Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the eventData struct, the name string, the raw data buffer (exactly rawDataLen bytes), the
 * stand-in handle, the element, and every subscriber struct with its eventName / listener string; rawDataTopic[256] is covered by ASan's stack redzones. PASS = the return code and
 * the ordered calls equal the CORRECT behaviour built here by an independent reference. crash_* cases ABORT on the original: they run last and unforked (RPD_ONLY=<name> runs one
 * case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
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
static std::string join(const std::vector<std::string> &v) { std::string s; for (auto &x : v) s += x + ","; return s; }

static int run(const rpd_case_t *tc, int fork_it)
{
	std::string ev = tc->evlen ? "Device." + std::string((size_t)tc->evlen - 7, 'e') : std::string("Device.Ev");
	rpd_calls.clear(); rpd_send_rc = tc->send_rc;
	struct _rbusHandle *h = (struct _rbusHandle *)malloc(sizeof(*h) + ROD_GUARD); memset(h, 0, sizeof(*h)); h->m_handleType = tc->htype ? 0xE0E0 : 0xD0D0;
	pthread_mutex_init(&h->handle_subsMutex, NULL);
	elementNode *el = (elementNode *)calloc(1, sizeof(*el) + ROD_GUARD); rpd_el = NULL;
	std::vector<std::pair<void *, size_t> > poisoned;
	std::vector<std::string> sub_names, sub_listeners;
	if (tc->elem != 3) h->elementRoot = (struct _elementNode *)el;
	if (tc->elem == 1 || tc->elem == 2) rpd_el = el;
	if (tc->elem == 1) {
		rtList_Create(&el->subscriptions);
		for (int i = 0; i < tc->nsubs; i++) {
			int k = tc->kind[i];
			rbusSubscription_t *s = NULL;
			if (k != 2) {
				s = (rbusSubscription_t *)calloc(1, sizeof(*s) + ROD_GUARD);
				s->eventName = k == 3 ? NULL : mkstr(ev + ".sub" + std::to_string(i)); s->listener = k == 4 ? NULL : mkstr("listener" + std::to_string(i));
				s->rawData = k != 1; s->subscriptionId = 100 * (uint32_t)(i + 1) + (k == 5 ? 55 : 1);
				poisoned.push_back({s, sizeof(*s)}); if (s->eventName) poisoned.push_back({s->eventName, strlen(s->eventName) + 1}); if (s->listener) poisoned.push_back({s->listener, strlen(s->listener) + 1});
			}
			rtList_PushBack(el->subscriptions, s, NULL);
		}
	}
	unsigned char *data = (unsigned char *)malloc((size_t)tc->datalen + ROD_GUARD); for (int i = 0; i < tc->datalen; i++) data[i] = (unsigned char)(i * 7 + 1);
	rpd_data = data;
	char *name = tc->nulls == 3 ? NULL : mkstr(ev);
	rbusEventRawData_t *ed = (rbusEventRawData_t *)malloc(sizeof(*ed) + ROD_GUARD); ed->name = name; ed->rawData = data; ed->rawDataLen = (unsigned)tc->datalen;
	rbusHandle_t hnd = tc->nulls == 1 ? NULL : (rbusHandle_t)h; rbusEventRawData_t *ep = tc->nulls == 2 ? NULL : ed;
	gp(h, sizeof(*h), true); gp(el, sizeof(*el), true); gp(data, (size_t)tc->datalen, true); gp(ed, sizeof(*ed), true); if (name) gp(name, strlen(name) + 1, true); for (auto &b : poisoned) gp(b.first, b.second, true);
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusEvent_PublishRawData(hnd, ep); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		return aborted;
	}
	rbusError_t ret = rbusEvent_PublishRawData(hnd, ep);
	gp(h, sizeof(*h), false); gp(el, sizeof(*el), false); gp(data, (size_t)tc->datalen, false); gp(ed, sizeof(*ed), false); if (name) gp(name, strlen(name) + 1, false); for (auto &b : poisoned) gp(b.first, b.second, false);
	printf("    ret %d, %zu calls\n", (int)ret, rpd_calls.size()); fflush(stdout);

	/* reference */
	rbusError_t wret = RBUS_ERROR_SUCCESS; std::vector<std::string> want;
	if (tc->nulls >= 1 && tc->nulls <= 3) wret = RBUS_ERROR_INVALID_INPUT;   /* NULL handle / eventData / name: rejected, no lookup */
	else if (tc->htype) wret = RBUS_ERROR_INVALID_HANDLE;
	else if (tc->elem == 3) wret = RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
	else {
		want.push_back("retrieve:" + ev);
		if (tc->elem == 0) wret = RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
		else if (tc->elem == 2) wret = RBUS_ERROR_NOSUBSCRIBERS;
		else {
			want.push_back("send:rawdata." + ev + "|" + std::to_string(tc->datalen) + "|d");
		}
	}
	if (ret != wret) { snprintf(why, sizeof(why), "returned %d, expected %d", (int)ret, (int)wret); return 0; }
	if (rpd_calls != want) { snprintf(why, sizeof(why), "calls \"%.220s\", expected \"%.220s\"", join(rpd_calls).c_str(), join(want).c_str()); return 0; }
	return 1;
}

extern "C" void run_all_tests_rbusEvent_PublishRawData(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("RPD_ONLY");
	for (int i = 0; rpd_suite[i].test_name != NULL; i++) {
		rpd_case_t *test = &rpd_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rbusEvent_PublishRawData: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
