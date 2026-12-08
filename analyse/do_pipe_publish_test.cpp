/*
 * TEST RUNNER: do_pipe_publish_test
 *
 * Poisoned around the call: the fifo_path[64] slot tail (the sprintf redirect target), the caller buffer past len bytes, the csi_session_t stand-in past its size.
 * check() compares status, open path / count, stored fd, and write count / fd / length with an independent model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mdp.h"

static void poison(int on, int len)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mdp_slot[MDP_SLOT_SZ], MDP_PAD);
    op(&mdp_buf[len], MDP_BUF + MDP_PAD - len);
    op(&mdp_csi_buf[sizeof(csi_session_t)], MDP_PAD);
}

static int check(const mdp_case_t *tc, int ret, int fd_after)
{
    int ok = 1, eret = 0, eopen = 0, ewrite = 0, efd = tc->fd;
    char epath[64];
    snprintf(epath, sizeof(epath), "/tmp/csi_motion_pipe%d", tc->sess);
    if (tc->csi_null) eret = -1;
    else {
        if (tc->fd < 0) { eopen = 1; efd = tc->open_ret; if (efd < 0) eret = -1; }
        if (eret == 0 && efd >= 0) { ewrite = 1; if (tc->write_ret < 0) eret = -1; }
    }
    if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (mdp_opens != eopen) { printf("    opens %d, expected %d\n", mdp_opens, eopen); ok = 0; }
    if (eopen && mdp_opens && strcmp(mdp_open_path, epath) != 0) { printf("    path '%s', expected '%s'\n", mdp_open_path, epath); ok = 0; }
    if (mdp_writes != ewrite) { printf("    writes %d, expected %d (descriptor %d)\n", mdp_writes, ewrite, efd); ok = 0; }
    if (ewrite && mdp_writes && (mdp_wfd != efd || mdp_wlen != tc->len)) { printf("    write(fd %d, len %d), expected (fd %d, len %d)\n", mdp_wfd, mdp_wlen, efd, tc->len); ok = 0; }
    if (!tc->csi_null && fd_after != efd) { printf("    csi_fd %d afterwards, expected %d\n", fd_after, efd); ok = 0; }
    return ok;
}

extern "C" void run_all_tests_do_pipe_publish(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mdp_suite[i].test_name != NULL; i++) {
        mdp_case_t *tc = &mdp_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_do_pipe_publish_input(tc);
        poison(1, tc->len);
        int ret = mdp_call(tc->null_buf ? NULL : mdp_buf, tc->len, tc->csi_null ? NULL : (csi_session_t *)mdp_csi_buf);
        poison(0, tc->len);
        int ok = check(tc, ret, ((csi_session_t *)mdp_csi_buf)->csi_fd);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\ndo_pipe_publish: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
