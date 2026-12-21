/*
 * TEST CASES / CONSTRUCTOR: construct_rbusHandle_FetchGetMultiTimeout
 *
 * rbusHandle_FetchGetMultiTimeout(handle): NULL handle returns 0. Otherwise it builds the file name "/tmp/rbus_<program name>_timeout_get_wildcard_query" (program name = __progname)
 * and returns rbusHandle_FetchTimeoutFromFile(fileName, handle->timeoutValues.getMultiTimeout): the value read from the file, else the handle's default.
 * Inputs crossed: program name lengths 0, 1, 4 ("main"), 50, 88, 89 (name of 126 characters, the longest that fits), 90 .. 127, 200 and 255, handle default 0 / 1 / 5000 /
 * UINT32_MAX, the stand-in returning the default or another value, NULL handle.
 * Expected (CORRECT behaviour): the return value of the stand-in, and exactly one call with the FULL file name "/tmp/rbus_<progname>_timeout_get_wildcard_query" and the handle's
 * getMultiTimeout (not the get / set timeout; a NULL handle: 0 and no call); the reference builds the name independently with std::string.
 * spec_* rows are wrong behaviour of the original that does not abort: with a program name of 90 characters or more the file name is cut in fileName[128] (the tail of
 * "_timeout_get_wildcard_query" is lost, so another file name is read). No array overflow / underflow (snprintf with BUF_LEN-1, last byte set to 0).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define U32MAX 4294967295u
/* {name, proglen, def, nulls, ret} */
fgm_case_t fgm_suite[] = {
 {"ok_progname_main",                    -1, 5000, 0, 5000},
 {"ok_returns_value_from_file",          -1, 5000, 0, 12345},
 {"ok_default_0",                        -1, 0, 0, 0},
 {"ok_default_1",                        -1, 1, 0, 1},
 {"ok_default_max",                      -1, U32MAX, 0, U32MAX},
 {"ok_progname_empty",                   0, 5000, 0, 5000},
 {"ok_progname_1",                       1, 5000, 0, 77},
 {"ok_progname_50",                      50, 5000, 0, 5000},
 {"ok_progname_88",                      88, 5000, 0, 5000},
 {"ok_progname_89_name_126_chars",       89, 5000, 0, 5000},
 {"ok_null_handle",                      -1, 5000, 1, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_progname_90_name_cut",           90, 5000, 0, 5000},
 {"spec_progname_91_name_cut",           91, 5000, 0, 5000},
 {"spec_progname_100_name_cut",          100, 5000, 0, 5000},
 {"spec_progname_120_name_cut",          120, 5000, 0, 5000},
 {"spec_progname_127_name_cut",          127, 5000, 0, 5000},
 {"spec_progname_200_name_cut",          200, 5000, 0, 5000},
 {"spec_progname_255_name_cut",          255, 5000, 0, 5000},
 {NULL, 0, 0, 0, 0}
};
