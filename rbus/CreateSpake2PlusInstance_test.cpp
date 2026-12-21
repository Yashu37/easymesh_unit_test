/*
 * TEST RUNNER: CreateSpake2PlusInstance_test
 *
 * opts are built here with the real rtMessage API. Poisoned around the call (here, never in the handler): ROD_GUARD bytes right behind the exact-size SPAKE2PLUS* slot the function
 * writes the context to (allocated with the guard inside the same chunk). The six char[256] option buffers are covered by ASan's stack redzones, the strings the stand-in spake2plus_init
 * receives are copied by length / read as C strings inside the call, so a read past a buffer is caught. opts and the decoded keys are library allocations (ASan redzones).
 * PASS = the return value and every argument seen by the spake2plus stand-ins equal the CORRECT behaviour listed in the construct file. crash_* cases ABORT on the original: they run last and
 * unforked (SP_ONLY=<name> runs one case, FORK_CRASH=1 forks each crash case).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

namespace {
char why[600];
void gp(const void *p, size_t n, bool on) { if (on) __asan_poison_memory_region((char *)p + n, ROD_GUARD); else __asan_unpoison_memory_region((char *)p + n, ROD_GUARD); }
const char *KEY[6] = {"spake2_client_id", "spake2_server_id", "spake2_auth_data", "spake2_group_name", "spake2_evpmd_name", "spake2_macfunc_name"};
const char *DEF[6] = {"client", "server", "Use SPAKE2+ latest version.", SP_GROUP_DEF, SP_HASH_DEF, SP_HMAC_DEF};
std::string val(int mode) { return mode == 1 ? "val" : mode == 2 ? std::string(255, 'a') : mode == 3 ? std::string(256, 'b') : mode == 4 ? std::string(300, 'c') : std::string(); }
const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string b64(const std::string &in)
{
	std::string o; size_t i = 0;
	for (; i + 2 < in.size(); i += 3) { unsigned v = ((unsigned char)in[i] << 16) | ((unsigned char)in[i + 1] << 8) | (unsigned char)in[i + 2]; o += B64[v >> 18]; o += B64[(v >> 12) & 63]; o += B64[(v >> 6) & 63]; o += B64[v & 63]; }
	return o;
}
std::string keyBytes(int mode, std::string &enc)   /* decoded bytes for mode 1 / 6, base64 text in enc */
{
	std::string raw = mode == 1 ? std::string("\x01\x02\x03\x04", 4) : std::string(48, '\0');
	if (mode == 6) for (int i = 0; i < 48; i++) raw[(size_t)i] = (char)(i * 5 + 1);
	if (mode == 1) enc = "AQIDBA=="; else enc = b64(raw);
	return raw;
}
void setKey(rtMessage m, const char *name, int mode, std::string &decoded)
{
	std::string enc;
	switch (mode) {
	case 0: break;
	case 1: case 6: decoded = keyBytes(mode, enc); rtMessage_SetString(m, name, enc.c_str()); break;
	case 2: rtMessage_SetString(m, name, "abc"); break;
	case 3: rtMessage_SetString(m, name, ""); break;
	case 4: rtMessage_SetInt32(m, name, 42); break;
	case 5: rtMessage_SetString(m, name, "!!!!"); break;
	}
}
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

int run(const sp_case_t *tc, int fork_it)
{
	rtMessage opts = NULL; rtMessage_Create(&opts);
	bool server = tc->role == 1;
	std::string Ldec, Wdec;
	if (tc->role == 1) rtMessage_SetBool(opts, "spake2_is_server", true);
	else if (tc->role == 2) rtMessage_SetBool(opts, "spake2_is_server", false);
	else if (tc->role == 3) rtMessage_SetInt32(opts, "spake2_is_server", 1);
	if (tc->psk == 1) rtMessage_SetString(opts, "spake2_psk", "secret"); else if (tc->psk == 3) rtMessage_SetString(opts, "spake2_psk", ""); else if (tc->psk == 4) rtMessage_SetInt32(opts, "spake2_psk", 7);
	setKey(opts, "spake2_verify_L", tc->L, Ldec); setKey(opts, "spake2_verify_w0", tc->w0, Wdec);
	for (int i = 0; i < 6; i++) { if (tc->id[i] == 6) rtMessage_SetInt32(opts, KEY[i], 9); else if (tc->id[i] != 0) rtMessage_SetString(opts, KEY[i], val(tc->id[i]).c_str()); }
	SPAKE2PLUS **slot = (SPAKE2PLUS **)malloc(sizeof(SPAKE2PLUS *) + ROD_GUARD); memset(slot, 0, sizeof(SPAKE2PLUS *) + ROD_GUARD);
	gp(slot, sizeof(SPAKE2PLUS *), true);
	sp_init_calls = sp_load_calls = sp_pwd_calls = sp_free_calls = 0; sp_rc_init = tc->rc_init; sp_rc_second = tc->rc_second;
	sp_init_rec = sp_init_rec_t(); sp_load_L.clear(); sp_load_w0.clear(); sp_pwd.clear();
	rtMessage arg = tc->null_opts ? NULL : opts;
	auto cleanup = [&]() { gp(slot, sizeof(SPAKE2PLUS *), false); if (*slot && sp_free_calls == 0) free(*slot); free(slot); rtMessage_Release(opts); };
	if (fork_it) {
		fflush(stdout); fflush(stderr);
		pid_t pid = fork();
		if (pid == 0) { CreateSpake2PlusInstance(arg, slot); _exit(0); }
		int st = 0; waitpid(pid, &st, 0);
		int aborted = !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		printf("    child %s (status 0x%x)\n", aborted ? "ABORTED (ASan above)" : "survived", st);
		gp(slot, sizeof(SPAKE2PLUS *), false); free(slot); rtMessage_Release(opts); return aborted;
	}
	rtError rc = CreateSpake2PlusInstance(arg, slot);
	gp(slot, sizeof(SPAKE2PLUS *), false);

	why[0] = 0; int ok = 1;
	rtError EINV = rtErrorFromErrno(EINVAL);
	/* ---- reference ---- */
	rtError wantRc = RT_OK; bool wantInit = true, wantSecond = true;
	if (tc->null_opts) { wantRc = EINV; wantInit = false; }
	else if (server) {
		if (tc->L == 0 || tc->L == 2 || tc->L == 3 || tc->L == 4 || tc->L == 5) { wantRc = EINV; wantInit = false; }
		else if (tc->w0 == 0 || tc->w0 == 2 || tc->w0 == 3 || tc->w0 == 4 || tc->w0 == 5) { wantRc = EINV; wantInit = false; }
	} else if (tc->psk == 0 || tc->psk == 4) { wantRc = EINV; wantInit = false; }
	std::string wantIds[6]; bool cutSpec[6] = {false}, nullSpec[6] = {false};
	for (int i = 0; i < 6; i++) { int m = tc->id[i]; wantIds[i] = m == 0 ? DEF[i] : val(m); if (m == 3 || m == 4) cutSpec[i] = true; if (m == 6) { nullSpec[i] = true; wantIds[i] = DEF[i]; } }
	bool anySpec = false; for (int i = 0; i < 6; i++) anySpec = anySpec || cutSpec[i] || nullSpec[i];
	if (wantInit && anySpec) {
		/* the value does not fit / is not a string: either rejected without reaching the library, or the full / default value reaches it */
		bool rejected = rc != RT_OK && sp_init_calls == 0;
		bool full = sp_init_calls == 1;
		if (full) {
			const std::string *got[6] = {&sp_init_rec.client, &sp_init_rec.server, &sp_init_rec.auth, &sp_init_rec.group, &sp_init_rec.evp, &sp_init_rec.mac};
			for (int i = 0; i < 6 && full; i++) if (*got[i] != wantIds[i]) full = false;
		}
		CHECK(rejected || full, "an id / name that does not fit 255 characters (or is not a string) was silently changed before reaching spake2plus_init");
		cleanup(); return ok;
	}
	CHECK(rc == wantRc || (wantInit && wantSecond && ((tc->rc_init != 0) || (tc->rc_second != 0)) && rc == RT_FAIL), "unexpected return value");
	if (ok && wantInit) {
		CHECK(sp_init_calls == 1, "spake2plus_init not called exactly once");
		const std::string *got[6] = {&sp_init_rec.client, &sp_init_rec.server, &sp_init_rec.auth, &sp_init_rec.group, &sp_init_rec.evp, &sp_init_rec.mac};
		for (int i = 0; i < 6; i++) if (ok && *got[i] != wantIds[i]) { snprintf(why, sizeof(why), "option %d reached spake2plus_init as \"%.40s\" (%zu), expected \"%.40s\" (%zu)", i, got[i]->c_str(), got[i]->size(), wantIds[i].c_str(), wantIds[i].size()); ok = 0; }
		CHECK(sp_init_rec.clen == wantIds[0].size() && sp_init_rec.slen == wantIds[1].size() && sp_init_rec.alen == wantIds[2].size(), "id lengths differ");
		CHECK(sp_init_rec.cs == (server ? 2 : 1), "role differs");
		if (tc->rc_init != 0) { CHECK(rc == RT_FAIL, "a failed spake2plus_init did not return RT_FAIL"); CHECK(sp_load_calls == 0 && sp_pwd_calls == 0, "second call made after a failed init"); CHECK(sp_free_calls == 0, "context freed although init failed"); }
		else if (server) {
			CHECK(sp_load_calls == 1 && sp_pwd_calls == 0, "load_L_w0 not called exactly once");
			CHECK(sp_load_L == Ldec && sp_load_w0 == Wdec, "decoded L / w0 differ");
			if (tc->rc_second != 0) { CHECK(rc == RT_FAIL, "failed load_L_w0 did not return RT_FAIL"); CHECK(sp_free_calls == 1, "context not freed once after a failed load"); }
			else { CHECK(rc == RT_OK, "not RT_OK"); CHECK(sp_free_calls == 0, "context freed on success"); CHECK(*slot != NULL, "no context returned"); }
		} else {
			CHECK(sp_pwd_calls == 1 && sp_load_calls == 0, "pwd_init not called exactly once");
			CHECK(sp_pwd == (tc->psk == 1 ? "secret" : ""), "psk differs");
			if (tc->rc_second != 0) { CHECK(rc == RT_FAIL, "failed pwd_init did not return RT_FAIL"); CHECK(sp_free_calls == 1, "context not freed once after a failed pwd_init"); }
			else { CHECK(rc == RT_OK, "not RT_OK"); CHECK(sp_free_calls == 0, "context freed on success"); CHECK(*slot != NULL, "no context returned"); }
		}
	} else if (ok) {
		CHECK(sp_init_calls == 0, "spake2plus_init called for a rejected input"); CHECK(sp_free_calls == 0, "context freed for a rejected input");
	}
	printf("    rc=%d init=%d load=%d pwd=%d free=%d\n", (int)rc, sp_init_calls, sp_load_calls, sp_pwd_calls, sp_free_calls); fflush(stdout);
	cleanup();
	return ok;
}
}

extern "C" void run_all_tests_CreateSpake2PlusInstance(void)
{
	int pass = 0, fail = 0, crashes = 0;
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	const char *only = getenv("SP_ONLY");
	for (int i = 0; sp_suite[i].test_name != NULL; i++) {
		sp_case_t *test = &sp_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int is_crash = strncmp(test->test_name, "crash_", 6) == 0, ok;
		if (is_crash && fork_crash) { ok = run(test, 1); if (ok) crashes++; }
		else                        ok = run(test, 0);
		if (ok) { pass++; printf("================== %s: \033[32m%s\033[0m ==============\n", test->test_name, is_crash && fork_crash ? "CRASH CONFIRMED" : "PASS"); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("CreateSpake2PlusInstance: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, crashes);
}
