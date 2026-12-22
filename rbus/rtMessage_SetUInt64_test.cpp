/*
 * TEST RUNNER: rtMessage_SetUInt64_test
 *
 * Calls su_rtMessage_SetUInt64 on a real rtMessage and reads the result back with the REAL rtMessage_GetUInt64 / rtMessage_GetString / rtMessage_ToString, comparing with an independent
 * reference (std::to_string of the value; the serialized JSON is parsed back by cJSON).
 * Poison (here, never in the handler): ROD_GUARD bytes behind the exact-size name string (guard inside the same chunk, poisoned from the NUL on), so a read of the name past its terminator is
 * reported as use-after-poison; buf[32] is the function's own stack array (ASan stack redzone) and the rtMessage / cJSON objects are library heap objects (ASan redzones).
 * SU_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sanitizer/asan_interface.h>
#include <cjson/cJSON.h>
#include "common.h"
#include <rtError.h>
#include <rtMessage.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)
std::string nameOf(int k) { switch (k) { case 0: return "value"; case 1: return ""; case 2: return std::string(10000, 'n'); case 3: return "a\"b\\c"; case 4: return "n\xc3\xa9\xe2\x82\xac"; default: return "a.b"; } }
char *guarded(const std::string &s) { char *p = (char *)malloc(s.size() + 1 + ROD_GUARD); memset(p, 0x5A, s.size() + 1 + ROD_GUARD); memcpy(p, s.c_str(), s.size() + 1); __asan_poison_memory_region(p + s.size() + 1, ROD_GUARD); return p; }
void unguard(char *p, size_t n) { if (p) { __asan_unpoison_memory_region(p + n + 1, ROD_GUARD); free(p); } }

int run(const su_case_t *tc)
{
	why[0] = 0; int ok = 1;
	rtMessage msg = NULL; rtMessage_Create(&msg);
	std::string name = nameOf(tc->namek), name2 = "second";
	char *n = guarded(name), *n2 = guarded(name2);
	std::string t1 = std::to_string(tc->v), t2 = std::to_string(tc->v2);
	rtError rc = RT_OK, rc2 = RT_OK;
	if (tc->scn == 6) { rtMessage_SetString(msg, "other", "x"); rtMessage_SetInt32(msg, "n", 7); rtMessage_SetBool(msg, "b", true); }
	rtMessage target = tc->scn == 2 ? NULL : msg;
	const char *nm = tc->scn == 3 ? NULL : n;
	rc = su_rtMessage_SetUInt64(target, nm, (uint64_t)tc->v);
	if (tc->scn == 4) rc2 = su_rtMessage_SetUInt64(msg, n, (uint64_t)tc->v2);
	if (tc->scn == 5) rc2 = su_rtMessage_SetUInt64(msg, n2, (uint64_t)tc->v2);

	if (tc->scn == 2 || tc->scn == 3) {
		CHECK(rc == RT_ERROR_INVALID_ARG, "a NULL argument did not return RT_ERROR_INVALID_ARG");
		char *s = NULL; uint32_t len = 0; rtMessage_ToString(msg, &s, &len);
		CHECK(s && std::string(s) == "{}", "a rejected call changed the message"); free(s);
	} else {
		CHECK(rc == RT_OK && rc2 == RT_OK, "set did not return RT_OK");
		uint64_t got = 12345; const char *str = NULL;
		bool second = tc->scn == 4;
		uint64_t wantV = second ? tc->v2 : tc->v; std::string wantS = second ? t2 : t1;
		if (tc->scn != 7) {
			CHECK(rtMessage_GetUInt64(msg, n, &got) == RT_OK, "rtMessage_GetUInt64 failed");
			CHECK(got == wantV, second ? "the second value did not replace the first (first value kept)" : "value read back differs");
			CHECK(rtMessage_GetString(msg, n, &str) == RT_OK && str && wantS == str, second ? "the second text did not replace the first (first text kept)" : "decimal text differs");
		}
		if (tc->scn == 5) { uint64_t g2 = 0; CHECK(rtMessage_GetUInt64(msg, n2, &g2) == RT_OK && g2 == tc->v2, "second name not stored"); CHECK(rtMessage_GetUInt64(msg, n, &got) == RT_OK && got == tc->v, "first name changed"); }
		if (tc->scn == 6) { const char *o = NULL; int32_t i = 0; bool b = false; CHECK(rtMessage_GetString(msg, "other", &o) == RT_OK && o && !strcmp(o, "x") && rtMessage_GetInt32(msg, "n", &i) == RT_OK && i == 7 && rtMessage_GetBool(msg, "b", &b) == RT_OK && b, "the other fields were damaged"); }
		/* the object must hold exactly one field per name set */
		char *s = NULL; uint32_t len = 0; rtMessage_ToString(msg, &s, &len);
		cJSON *j = s ? cJSON_Parse(s) : NULL;
		CHECK(j != NULL, "serialized JSON does not parse");
		if (j) {
			int expectFields = (tc->scn == 5 ? 2 : 1) + (tc->scn == 6 ? 3 : 0) + (second ? 1 : 0);  /* second: cJSON keeps both, see below */
			int fields = cJSON_GetArraySize(j);
			if (second) CHECK(fields == 1, "setting the same name twice left two fields in the object");
			else CHECK(fields == expectFields, "number of fields in the object differs");
			cJSON *it = cJSON_GetObjectItemCaseSensitive(j, name.c_str());
			if (!second && tc->namek != 1) CHECK(it && cJSON_IsString(it) && wantS == it->valuestring, "serialized text differs from the decimal value");
		}
		cJSON_Delete(j); free(s);
	}
	printf("    rc=%d rc2=%d\n", (int)rc, (int)rc2); fflush(stdout);
	unguard(n, name.size()); unguard(n2, name2.size());
	rtMessage_Release(msg);
	return ok;
}
}

extern "C" void run_all_tests_rtMessage_SetUInt64(void)
{
	int pass = 0, fail = 0;
	const char *only = getenv("SU_ONLY");
	for (int i = 0; su_suite[i].test_name != NULL; i++) {
		su_case_t *test = &su_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("rtMessage_SetUInt64: %d cases, %d passed, %d failed (0 crash cases confirmed)\n", pass + fail, pass, fail);
}
