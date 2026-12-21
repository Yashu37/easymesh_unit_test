/*
 * TEST CASES / CONSTRUCTOR: construct_rbusHandle_FetchSetMultiTimeout
 *
 * rbusHandle_FetchSetMultiTimeout(handle): NULL handle returns 0. Otherwise it builds the file name "/tmp/rbus_<program name>_timeout_setMulti" (program name = __progname)
 * and returns rbusHandle_FetchTimeoutFromFile(fileName, handle->timeoutValues.setMultiTimeout): the value read from the file, else the handle's default.
 * Inputs crossed: program name lengths 0, 1, 4 ("main"), 50, 98, 99 (name of 126 characters, the longest that fits), 100 .. 127, 200 and 255, handle default 0 / 1 / 5000 /
 * UINT32_MAX, the stand-in returning the default or another value, NULL handle.
 * Expected (CORRECT behaviour): the return value of the stand-in, and exactly one call with the FULL file name "/tmp/rbus_<progname>_timeout_setMulti" and the handle's
 * setMultiTimeout (not the get / set / get-multi timeout; a NULL handle: 0 and no call); the reference builds the name independently with std::string.
 * spec_* rows are wrong behaviour of the original that does not abort: with a program name of 100 characters or more the file name is cut in fileName[128] (the tail of
 * "_timeout_setMulti" is lost, so another file name is read). No array overflow / underflow (snprintf with BUF_LEN-1, last byte set to 0).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

#define U32MAX 4294967295u
/* {name, proglen, def, nulls, ret} */
fsm_case_t fsm_suite[] = {
 {"ok_progname_main",                    -1, 5000, 0, 5000},
 {"ok_returns_value_from_file",          -1, 5000, 0, 12345},
 {"ok_default_0",                        -1, 0, 0, 0},
 {"ok_default_1",                        -1, 1, 0, 1},
 {"ok_default_max",                      -1, U32MAX, 0, U32MAX},
 {"ok_progname_empty",                   0, 5000, 0, 5000},
 {"ok_progname_1",                       1, 5000, 0, 77},
 {"ok_progname_50",                      50, 5000, 0, 5000},
 {"ok_progname_98",                      98, 5000, 0, 5000},
 {"ok_progname_99_name_126_chars",       99, 5000, 0, 5000},
 {"ok_null_handle",                      -1, 5000, 1, 0},
 /* wrong behaviour on the original (stay failing) */
 {"spec_progname_100_name_cut",          100, 5000, 0, 5000},
 {"spec_progname_101_name_cut",          101, 5000, 0, 5000},
 {"spec_progname_110_name_cut",          110, 5000, 0, 5000},
 {"spec_progname_120_name_cut",          120, 5000, 0, 5000},
 {"spec_progname_127_name_cut",          127, 5000, 0, 5000},
 {"spec_progname_200_name_cut",          200, 5000, 0, 5000},
 {"spec_progname_255_name_cut",          255, 5000, 0, 5000},
 {NULL, 0, 0, 0, 0}
};
