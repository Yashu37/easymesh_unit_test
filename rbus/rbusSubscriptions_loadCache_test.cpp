/*
 * TEST RUNNER: rbusSubscriptions_loadCache_test
 *
 * Case files are written here with the real rbusBuffer TLV writers (and patched / truncated per case), in a private mkdtemp directory; the /tmp/.rbus/<pid>_<componentId> files that make a
 * listener "alive" are created and removed per case. Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the subscriptions struct, its tmpDir string and its
 * componentName string (exact-size heap objects of the runner). The file buffer, the loaded subscriptions and their strings are allocated inside the library / handler (malloc is
 * intercepted, every one has an ASan redzone behind it; a longer poison there would reach the next chunk); filePath[256] / filename[256] are covered by ASan's stack redzones.
 * PASS = the loaded list (order, listener, event name, every int, filter present, no instances / tokens), the number of cache saves and the cache file (kept or removed) equal the CORRECT
 * behaviour computed by an independent strict parser of the file bytes. crash_* cases ABORT on the original: they run last and unforked (LS_ONLY=<name> runs one case, FORK_CRASH=1 forks
 * each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"
typedef struct _rbusSubscriptions *rbusSubscriptions_t;   /* common.h only has the struct: another harness file typedefs rbusSubscriptions_t differently */

namespace {
char why[900];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
char *mkstr(const std::string &s)
{
	char *p = (char *)malloc(s.size() + 1 + ROD_GUARD);
	memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1);
	return p;
}
std::string g_base; bool g_rbus_dir_created = false; int g_dead_pid = 0;

struct Rec { std::string listener, ev; int cid, iv, du, ap, sid, raw, hf; };
void put16(std::vector<unsigned char> &v, size_t at, unsigned x) { v[at] = (unsigned char)(x & 0xff); v[at + 1] = (unsigned char)(x >> 8); }
int pidOf(const std::string &l)   /* digits after the last '.', 0 when none */
{
	size_t d = l.rfind('.'); if (d == std::string::npos) return 0;
	return atoi(l.c_str() + d + 1);
}
std::string tmpRbusFile(int pid, int cid) { return "/tmp/.rbus/" + std::to_string(pid) + "_" + std::to_string(cid); }

/* strict reference parser of the cache file */
bool parseStrict(const std::vector<unsigned char> &d, const std::vector<size_t> &fbytes, std::vector<Rec> &out)
{
	size_t pos = 0, n = d.size(); size_t idx = 0;
	auto u16 = [&](size_t at) { return (unsigned)d[at] | ((unsigned)d[at + 1] << 8); };
	auto str = [&](std::string &s) -> bool {
		if (pos + 4 > n) return false;
		unsigned type = u16(pos), len = u16(pos + 2);
		if (type != RBUS_STRING || len < 1 || len > 255 || pos + 4 + len > n) return false;
		if (d[pos + 4] == 0) return false;               /* must be a non-empty string */
		s.assign((const char *)&d[pos + 4]); pos += 4 + len; return true; };
	auto i32 = [&](int &v) -> bool {
		if (pos + 8 > n) return false;
		if (u16(pos) != RBUS_INT32 || u16(pos + 2) != 4) return false;
		v = (int)((unsigned)d[pos + 4] | ((unsigned)d[pos + 5] << 8) | ((unsigned)d[pos + 6] << 16) | ((unsigned)d[pos + 7] << 24)); pos += 8; return true; };
	while (pos < n) {
		Rec r; int hf;
		if (!str(r.listener) || !str(r.ev) || !i32(r.cid) || !i32(r.iv) || !i32(r.du) || !i32(r.ap) || !i32(r.sid) || !i32(r.raw) || !i32(hf)) return false;
		r.hf = hf;
		if (hf) { size_t fb = idx < fbytes.size() ? fbytes[idx] : 0; if (fb == 0 || pos + fb > n) return false; pos += fb; }
		out.push_back(r); idx++;
	}
	return true;
}

void freeSubs(rbusSubscriptions_t s)
{
	if (!s->subList) return;
	rtListItem it; rtList_GetFront(s->subList, &it);
	while (it) {
		rbusSubscription_t *sub; rtListItem_GetData(it, (void **)&sub);
		if (sub) { free(sub->listener); free(sub->eventName); if (sub->filter) rbusFilter_Release(sub->filter); if (sub->instances) rtList_Destroy(sub->instances, NULL); free(sub); }
		rtListItem_GetNext(it, &it);
	}
	rtList_Destroy(s->subList, NULL); s->subList = NULL;
}

int run(const ls_case_t *tc, int fork_it)
{
	std::string comp = tc->complen > 0 ? std::string((size_t)tc->complen, 'c') : std::string("comp");
	std::string path = g_base + "/rbus_subs_" + comp;
	unlink(path.c_str()); rmdir(path.c_str()); unlink((path + ".target").c_str());
	/* --- build the file --- */
	rbusBuffer_t b; rbusBuffer_Create(&b);
	std::vector<size_t> start, llen, elen_b, fbytes; std::vector<std::string> created;
	for (int i = 0; i < tc->nrec; i++) {
		const ls_rec_t &r = tc->rec[i];
		int mypid = (int)getpid();
		std::string l = r.lk == 0 || r.lk == 4 ? "inbox." + std::to_string(mypid) : r.lk == 1 ? "inbox." + std::to_string(g_dead_pid) : r.lk == 2 ? std::string("nodotname") : r.lk == 6 ? "a.b.c." + std::to_string(mypid) : r.lk == 5 ? std::string(1, '\0') + "inbox." + std::to_string(mypid) : std::string();
		std::string ev = "Device.Ev"; while ((int)ev.size() < r.elen) ev += 'e'; ev.resize((size_t)r.elen);
		start.push_back((size_t)b->posWrite); llen.push_back(l.size() + 1); elen_b.push_back(ev.size() + 1);
		rbusBuffer_WriteStringTLV(b, l.c_str(), (int)l.size() + 1); rbusBuffer_WriteStringTLV(b, ev.c_str(), (int)ev.size() + 1);
		rbusBuffer_WriteInt32TLV(b, r.cid); rbusBuffer_WriteInt32TLV(b, r.interval); rbusBuffer_WriteInt32TLV(b, r.duration); rbusBuffer_WriteInt32TLV(b, r.autoPublish);
		rbusBuffer_WriteInt32TLV(b, r.sid); rbusBuffer_WriteInt32TLV(b, r.raw); rbusBuffer_WriteInt32TLV(b, r.hasFilter);
		size_t fb = 0;
		if (r.hasFilter) { size_t b0 = (size_t)b->posWrite; rbusValue_t v; rbusFilter_t f; rbusValue_Init(&v); rbusValue_SetInt32(v, 5); rbusFilter_InitRelation(&f, RBUS_FILTER_OPERATOR_GREATER_THAN, v); rbusFilter_Encode(f, b); rbusFilter_Release(f); rbusValue_Release(v); fb = (size_t)b->posWrite - b0; }
		fbytes.push_back(fb);
		if (r.lk == 0 || r.lk == 6) { std::string fn = tmpRbusFile(mypid, r.cid); FILE *t = fopen(fn.c_str(), "w"); if (t) { fclose(t); created.push_back(fn); } }
	}
	std::vector<unsigned char> bytes(b->data, b->data + b->posWrite); rbusBuffer_Destroy(b);
	if (tc->corrupt >= 1 && tc->corrupt <= 10) {
		size_t s = start[(size_t)tc->cidx], eo = s + 4 + llen[(size_t)tc->cidx], io = eo + 4 + elen_b[(size_t)tc->cidx];
		switch (tc->corrupt) {
		case 1: put16(bytes, s, RBUS_INT32); break;
		case 2: put16(bytes, s + 2, 0); break;
		case 3: put16(bytes, s + 2, 256); break;
		case 4: put16(bytes, s + 2, 60000); break;
		case 5: put16(bytes, eo + 2, 0); break;
		case 6: put16(bytes, eo + 2, 256); break;
		case 7: put16(bytes, eo, RBUS_INT32); break;
		case 8: put16(bytes, io, 0xFFFF); put16(bytes, io + 2, 0x7777); break;
		case 9: put16(bytes, io + 2, 1); break;
		case 10: put16(bytes, io, RBUS_STRING); break;
		}
	}
	if (tc->corrupt == 11) { bytes.push_back(0x11); bytes.push_back(0x22); bytes.push_back(0x33); }
	if (tc->corrupt == 12) bytes.push_back(0x77);
	if (tc->trunc) bytes.resize(bytes.size() > (size_t)tc->trunc ? bytes.size() - (size_t)tc->trunc : 0);
	if (tc->fmode == 6) bytes.assign(64, 0xAA);
	if (tc->fmode == 2) bytes.clear();
	/* --- place the file --- */
	auto writeFile = [&](const std::string &p) { FILE *f = fopen(p.c_str(), "wb"); if (bytes.size()) fwrite(bytes.data(), 1, bytes.size(), f); fclose(f); };
	switch (tc->fmode) {
	case 1: break;
	case 3: mkdir(path.c_str(), 0700); break;
	case 5: writeFile(path + ".target"); chmod((path + ".target").c_str(), 0600); symlink((path + ".target").c_str(), path.c_str()); break;
	default: writeFile(path); chmod(path.c_str(), tc->fmode == 4 ? 0660 : tc->fmode == 7 ? 0666 : 0600); break;
	}
	/* --- subscriptions object --- */
	rbusSubscriptions_t subs = (rbusSubscriptions_t)calloc(1, sizeof(*subs) + ROD_GUARD);
	subs->componentName = tc->nulls == 3 ? NULL : mkstr(comp); subs->tmpDir = tc->nulls == 2 ? NULL : mkstr(g_base);
	rtList_Create(&subs->subList);
	rbusSubscriptions_t arg = tc->nulls == 1 ? NULL : subs;
	std::vector<std::pair<void *, size_t> > poisoned = {{subs, sizeof(*subs)}};
	if (subs->componentName) poisoned.push_back({subs->componentName, comp.size() + 1}); if (subs->tmpDir) poisoned.push_back({subs->tmpDir, g_base.size() + 1});
	for (auto &p : poisoned) gp(p.first, p.second, true);
	lc_saves = 0;
	auto cleanup = [&]() { unlink(path.c_str()); rmdir(path.c_str()); unlink((path + ".target").c_str()); for (auto &f : created) unlink(f.c_str()); };
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { rbusSubscriptions_loadCache(arg); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		cleanup(); return aborted;
	}
	rbusSubscriptions_loadCache(arg);
	for (auto &p : poisoned) gp(p.first, p.second, false);
	struct stat sb; bool fileAfter = lstat(path.c_str(), &sb) == 0;
	int saves = lc_saves;

	/* --- reference --- */
	std::vector<Rec> want; bool bad = false; bool accepted = tc->nulls == 0 && tc->fmode != 1 && tc->fmode != 3 && tc->fmode != 4 && tc->fmode != 5 && tc->fmode != 7;
	int dropped = 0;
	if (accepted) {
		std::vector<Rec> parsed; bad = !parseStrict(bytes, fbytes, parsed);
		if (bytes.empty()) bad = true;
		for (auto &r : parsed) {
			int pid = pidOf(r.listener);
			bool running = pid == 0 || kill(pid, 0) == 0;
			if (running && access(tmpRbusFile(pid, r.cid).c_str(), F_OK) == 0) want.push_back(r); else dropped++;
		}
	}
	bool wantSaves = accepted && !bad && dropped > 0;
	bool wantFile = tc->fmode == 1 ? false : (accepted ? !bad : true);
	why[0] = 0; int ok = 1;
	std::vector<rbusSubscription_t *> got; { rtListItem it; rtList_GetFront(subs->subList, &it); while (it) { rbusSubscription_t *s; rtListItem_GetData(it, (void **)&s); got.push_back(s); rtListItem_GetNext(it, &it); } }
	if (got.size() != want.size()) { snprintf(why, sizeof(why), "loaded %zu subscriptions, expected %zu", got.size(), want.size()); ok = 0; }
	else for (size_t i = 0; i < got.size() && ok; i++) {
		rbusSubscription_t *s = got[i]; const Rec &w = want[i];
		if (!s || !s->listener || !s->eventName || w.listener != s->listener || w.ev != s->eventName || s->componentId != w.cid || s->interval != w.iv || s->duration != w.du || (int)s->autoPublish != (w.ap != 0) || (int)s->subscriptionId != w.sid || (int)s->rawData != (w.raw != 0) || (s->filter != NULL) != (w.hf != 0) || s->tokens != NULL || s->element != NULL || s->instances == NULL) {
			snprintf(why, sizeof(why), "subscription %zu differs from the file record (listener \"%s\" event \"%.40s\")", i, s && s->listener ? s->listener : "(null)", s && s->eventName ? s->eventName : "(null)"); ok = 0; }
	}
	if (ok && saves != (wantSaves ? 1 : 0)) { snprintf(why, sizeof(why), "cache saved %d times, expected %d", saves, wantSaves ? 1 : 0); ok = 0; }
	if (ok && fileAfter != wantFile) { snprintf(why, sizeof(why), "cache file %s after the call, expected %s", fileAfter ? "kept" : "removed", wantFile ? "kept" : "removed"); ok = 0; }
	printf("    loaded %zu (expected %zu), saves %d, file %s\n", got.size(), want.size(), saves, fileAfter ? "kept" : "removed"); fflush(stdout);
	freeSubs(subs); free(subs->componentName); free(subs->tmpDir); free(subs);
	cleanup();
	return ok;
}
}

extern "C" void run_all_tests_rbusSubscriptions_loadCache(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("LS_ONLY");
	char tmpl[] = "/tmp/lc_XXXXXX"; char *d = mkdtemp(tmpl);
	if (!d) { printf("mkdtemp failed\n"); return; }
	g_base = d;
	struct stat sb; if (stat("/tmp/.rbus", &sb) != 0) { mkdir("/tmp/.rbus", 0777); g_rbus_dir_created = true; }
	for (int p = 4000000; p > 3000000; p--) if (kill(p, 0) != 0 && errno == ESRCH) { g_dead_pid = p; break; }
	for (int i = 0; ls_suite[i].test_name != NULL; i++) {
		ls_case_t *test = &ls_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	rmdir(g_base.c_str()); if (g_rbus_dir_created) rmdir("/tmp/.rbus");
	printf("rbusSubscriptions_loadCache: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
