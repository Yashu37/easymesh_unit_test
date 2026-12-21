/*
 * TEST RUNNER: rbusSubscriptions_saveCache_test
 *
 * Subscriptions are built here in a private mkdtemp directory. Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the subscriptions struct, its tmpDir and
 * componentName strings, every rbusSubscription_t and every listener / eventName string (exact-size heap objects of the runner, so a read past a terminator or a struct is caught). The
 * file buffer is allocated in the library (ASan redzone); filePath[256] is covered by ASan's stack redzone.
 * PASS = the file after the call (kept / removed / untouched, mode 0600 when created, and every byte) equals the CORRECT behaviour computed here by an independent encoder: records of
 * the subscriptions loadCache can read back, in order. crash_* cases ABORT on the original: they run last and unforked (SS_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
typedef struct _rbusSubscriptions *rbusSubscriptions_t;

namespace {
char why[900];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
std::string g_base;
std::string listenerOf(int k) { return k == 0 ? "inbox.1234" : k == 3 ? std::string(254, 'L') : k == 4 ? std::string(300, 'L') : k == 2 ? std::string() : std::string(); }
std::string eventOf(int k) { return k == 0 ? "Device.Ev" : k == 2 ? std::string(254, 'E') : k == 3 ? std::string(300, 'E') : std::string(); }
void put16(std::vector<unsigned char> &v, unsigned x) { v.push_back((unsigned char)(x & 0xff)); v.push_back((unsigned char)(x >> 8)); }
void putStr(std::vector<unsigned char> &v, const std::string &s) { put16(v, RBUS_STRING); put16(v, (unsigned)s.size() + 1); v.insert(v.end(), s.begin(), s.end()); v.push_back(0); }
void putI32(std::vector<unsigned char> &v, int x) { put16(v, RBUS_INT32); put16(v, 4); for (int i = 0; i < 4; i++) v.push_back((unsigned char)(((unsigned)x >> (8 * i)) & 0xff)); }
std::vector<unsigned char> filterBytes()
{
	rbusValue_t val; rbusFilter_t f; rbusBuffer_t b; rbusBuffer_Create(&b);
	rbusValue_Init(&val); rbusValue_SetInt32(val, 5); rbusFilter_InitRelation(&f, RBUS_FILTER_OPERATOR_GREATER_THAN, val); rbusFilter_Encode(f, b);
	std::vector<unsigned char> r(b->data, b->data + b->posWrite); rbusFilter_Release(f); rbusValue_Release(val); rbusBuffer_Destroy(b); return r;
}

int run(const ss_case_t *tc, int fork_it)
{
	std::string comp = tc->complen > 0 ? std::string((size_t)tc->complen, 'c') : std::string("comp");
	std::string path = g_base + "/rbus_subs_" + comp, target = path + ".target";
	std::vector<unsigned char> oldBytes(500, 0xEE);
	auto cleanPath = [&]() { unlink(path.c_str()); rmdir(path.c_str()); unlink(target.c_str()); };
	cleanPath();
	auto writeFile = [&](const std::string &p, mode_t m) { FILE *f = fopen(p.c_str(), "wb"); fwrite(oldBytes.data(), 1, oldBytes.size(), f); fclose(f); chmod(p.c_str(), m); };
	switch (tc->pre) {
	case 1: writeFile(path, 0600); break;
	case 2: writeFile(path, 0660); break;
	case 3: mkdir(path.c_str(), 0700); break;
	case 4: writeFile(target, 0600); symlink(target.c_str(), path.c_str()); break;
	case 5: writeFile(path, 0666); break;
	}
	/* --- subscriptions --- */
	rbusSubscriptions_t subs = (rbusSubscriptions_t)calloc(1, sizeof(*subs) + ROD_GUARD);
	subs->componentName = tc->nulls == 3 ? NULL : mkstr(comp); subs->tmpDir = tc->nulls == 2 ? NULL : mkstr(g_base);
	rtList_Create(&subs->subList);
	std::vector<std::pair<void *, size_t> > poisoned = {{subs, sizeof(*subs)}};
	if (subs->componentName) poisoned.push_back({subs->componentName, comp.size() + 1}); if (subs->tmpDir) poisoned.push_back({subs->tmpDir, g_base.size() + 1});
	std::vector<unsigned char> want; std::vector<rbusSubscription_t *> made;
	for (int i = 0; i < tc->nsub; i++) {
		const ss_sub_t &c = tc->sub[i];
		if (c.lk == 5) { rtList_PushBack(subs->subList, NULL, NULL); continue; }
		rbusSubscription_t *s = (rbusSubscription_t *)malloc(sizeof(*s) + ROD_GUARD); memset(s, 0, sizeof(*s) + ROD_GUARD);
		std::string l = listenerOf(c.lk), e = eventOf(c.ek);
		s->listener = c.lk == 1 ? NULL : mkstr(l); s->eventName = c.ek == 1 ? NULL : mkstr(e);
		s->componentId = c.cid; s->interval = c.interval; s->duration = c.duration; s->autoPublish = c.autoPublish != 0; s->subscriptionId = (uint32_t)c.sid; s->rawData = c.raw != 0;
		if (c.filter) { rbusValue_t v; rbusValue_Init(&v); rbusValue_SetInt32(v, 5); rbusFilter_InitRelation(&s->filter, RBUS_FILTER_OPERATOR_GREATER_THAN, v); rbusValue_Release(v); }
		rtList_PushBack(subs->subList, s, NULL); made.push_back(s);
		poisoned.push_back({s, sizeof(*s)}); if (s->listener) poisoned.push_back({s->listener, l.size() + 1}); if (s->eventName) poisoned.push_back({s->eventName, e.size() + 1});
		bool readable = c.lk != 1 && c.ek != 1 && !l.empty() && l.size() <= 254 && !e.empty() && e.size() <= 254;
		if (readable) {
			putStr(want, l); putStr(want, e); putI32(want, c.cid); putI32(want, c.interval); putI32(want, c.duration); putI32(want, c.autoPublish != 0 ? 1 : 0);
			putI32(want, c.sid); putI32(want, c.raw != 0 ? 1 : 0); putI32(want, c.filter ? 1 : 0);
			if (c.filter) { std::vector<unsigned char> fb = filterBytes(); want.insert(want.end(), fb.begin(), fb.end()); }
		}
	}
	for (auto &p : poisoned) gp(p.first, p.second, true);
	rbusSubscriptions_t arg = tc->nulls == 1 ? NULL : subs;
	auto cleanup = [&]() {
		for (auto &p : poisoned) gp(p.first, p.second, false);
		rtListItem it; if (subs->subList) { rtList_GetFront(subs->subList, &it); while (it) { rbusSubscription_t *s; rtListItem_GetData(it, (void **)&s); if (s) { free(s->listener); free(s->eventName); if (s->filter) rbusFilter_Release(s->filter); free(s); } rtListItem_GetNext(it, &it); } rtList_Destroy(subs->subList, NULL); }
		free(subs->componentName); free(subs->tmpDir); free(subs); cleanPath();
	};
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusSubscriptions_saveCache(arg); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		cleanup(); return aborted;
	}
	rbusSubscriptions_saveCache(arg);
	for (auto &p : poisoned) gp(p.first, p.second, false);

	/* --- reference --- */
	why[0] = 0; int ok = 1;
	struct stat sb; bool exists = lstat(path.c_str(), &sb) == 0;
	bool rejected = tc->pre == 2 || tc->pre == 3 || tc->pre == 4 || tc->pre == 5;
	std::vector<unsigned char> got;
	if (exists && S_ISREG(sb.st_mode)) { FILE *f = fopen(path.c_str(), "rb"); unsigned char tmp[4096]; size_t n; while ((n = fread(tmp, 1, sizeof tmp, f)) > 0) got.insert(got.end(), tmp, tmp + n); fclose(f); }
	if (tc->nsub == 0) { if (exists) { snprintf(why, sizeof(why), "file still exists after saving an empty list"); ok = 0; } }
	else if (tc->nulls == 1) { if (exists) { snprintf(why, sizeof(why), "a file appeared for NULL subscriptions"); ok = 0; } }
	else if (tc->nulls == 2 || tc->nulls == 3) { if (exists && tc->pre == 0) { snprintf(why, sizeof(why), "a file was created at the normal path with a NULL tmpDir / componentName"); ok = 0; } }
	else if (rejected) {
		bool same = exists && ((tc->pre == 3 && S_ISDIR(sb.st_mode)) || (tc->pre == 4 && S_ISLNK(sb.st_mode)) || ((tc->pre == 2 || tc->pre == 5) && got == oldBytes));
		if (!same) { snprintf(why, sizeof(why), "a rejected cache file (pre=%d) was modified or removed", tc->pre); ok = 0; }
		if (ok && tc->pre == 4) { FILE *f = fopen(target.c_str(), "rb"); std::vector<unsigned char> t(500); size_t n = f ? fread(t.data(), 1, 500, f) : 0; if (f) fclose(f); if (n != 500 || t != oldBytes) { snprintf(why, sizeof(why), "the symlink target was modified"); ok = 0; } }
	}
	else {
		if (!exists || !S_ISREG(sb.st_mode)) { snprintf(why, sizeof(why), "no cache file written"); ok = 0; }
		else if (got != want) { snprintf(why, sizeof(why), "file has %zu bytes, expected %zu (%s)", got.size(), want.size(), got.size() == want.size() ? "content differs" : "length differs"); ok = 0; }
		else if (tc->pre == 0 && (sb.st_mode & 0777) != 0600) { snprintf(why, sizeof(why), "created with mode %o, expected 600", sb.st_mode & 0777); ok = 0; }
	}
	printf("    file %s, %zu bytes (expected %zu)\n", exists ? "present" : "absent", got.size(), tc->nsub == 0 || rejected ? (size_t)0 : want.size()); fflush(stdout);
	cleanup();
	return ok;
}
}

extern "C" void run_all_tests_rbusSubscriptions_saveCache(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("SS_ONLY");
	char tmpl[] = "/tmp/sc_XXXXXX"; char *d = mkdtemp(tmpl);
	if (!d) { printf("mkdtemp failed\n"); return; }
	g_base = d;
	for (int i = 0; ss_suite[i].test_name != NULL; i++) {
		ss_case_t *test = &ss_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	std::string rm = "rm -rf " + g_base; if (system(rm.c_str())) {}
	printf("rbusSubscriptions_saveCache: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
