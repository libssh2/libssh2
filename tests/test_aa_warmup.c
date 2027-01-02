/* Copyright (C) Viktor Szakats
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* Warm-up test. Always return success.
   Workaround for CI/container/etc flakiness on the first run. */

#include "runner.h"

int test(LIBSSH2_SESSION *session)
{
    size_t len = 0;
    int type = 0;

    fprintf(stdout, "libssh2_version(0): %s\n", libssh2_version(0));
    fprintf(stdout, "libssh2_build_options(): %s\n", libssh2_build_options());

    (void)libssh2_session_hostkey(session, &len, &type);

    fprintf(stdout,
            "libssh2_session_hostkey() returned len, type: %ld, %d\n",
            (long)len, type);

    return 0;  /* always return success */
}
