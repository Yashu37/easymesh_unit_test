/*
 * TEST CASES / CONSTRUCTOR: construct_rbusHandle_FetchSetTimeout
 *
 * rbusHandle_FetchSetTimeout(handle): NULL handle returns 0. Otherwise it builds the file name "/tmp/rbus_<program name>_timeout_set" (program name = __progname) and returns
 * rbusHandle_FetchTimeoutFromFile(fileName, handle->timeoutValues.setTimeout): the value read from the file, else the handle's default.
 * Inputs crossed: program name lengths 0, 1, 4 ("main"), 50, 100, 104 (name of 126 characters, the longest that fits), 105 .. 127, 200 and 255, handle default 0 / 1 / 5000 /
 * UINT32_MAX, the stand-in returning the default or another value, NULL handle.
 * Expected (CORRECT behaviour): the return value of the stand-in, and exactly one call with the FULL file name "/tmp/rbus_<progname>_timeout_set" and the handle's default (a NULL handle: 0
 * and no call); the reference builds the name independently with std::string.
 * spec_* rows are wrong behaviour of the original that does not abort: with a program name of 105 characters or more the file name is cut in fileName[128] (the tail of "_timeout_set"
 * is lost, so another file name is read). No array overflow / underflow (snprintf with BUF_LEN-1, last byte set to 0).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define U32MAX 4294967295u
/* {name, proglen, def, nulls, ret} */
fst_case_t fst_suite[] = {
 {"ok_progname_main",                    -1, 5000, 0, 5000},
 {"ok_returns_value_from_file",          -1, 5000, 0, 12345},
 {"ok_default_0",                        -1, 0, 0, 0},
 {"ok_default_1",                        -1, 1, 0, 1},
 {"ok_default_max",                      -1, U32MAX, 0, U32MAX},
 {"ok_progname_empty",                   0, 5000, 0, 5000},
 {"ok_progname_1",                       1, 5000, 0, 77},
 {"ok_progname_50",                      50, 5000, 0, 5000},
 {"ok_progname_100",                     100, 5000, 0, 5000},
 {"ok_progname_103",                     103, 5000, 0, 5000},
 {"ok_progname_104_name_126_chars",      104, 5000, 0, 5000},
 {"ok_null_handle",                      -1, 5000, 1, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_progname_105_name_cut",          105, 5000, 0, 5000},
 {"spec_progname_106_name_cut",          106, 5000, 0, 5000},
 {"spec_progname_120_name_cut",          120, 5000, 0, 5000},
 {"spec_progname_127_name_cut",          127, 5000, 0, 5000},
 {"spec_progname_200_name_cut",          200, 5000, 0, 5000},
 {"spec_progname_255_name_cut",          255, 5000, 0, 5000},
 {NULL, 0, 0, 0, 0}
};
