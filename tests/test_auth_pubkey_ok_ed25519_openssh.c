/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "runner.h"

int test(LIBSSH2_SESSION *session)
{
#if LIBSSH2_ED25519
    /* set in Dockerfile */
    if(test_auth_pubkey(session, 0,
                        "libssh2",
                        NULL,
                        "keys/id_ed25519_openssh.pub",
                        "keys/id_ed25519_openssh"))
        return 1;

    /* set in Dockerfile */
    if(test_auth_pubkey(session, TEST_AUTH_FROMMEM,
                        "libssh2",
                        NULL,
                        NULL,
                        "keys/id_ed25519_openssh"))
        return 1;
#else
    (void)session;
#endif
    return 0;
}
