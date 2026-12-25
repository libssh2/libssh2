---
c: Copyright (C) The libssh2 project and its contributors.
SPDX-License-Identifier: BSD-3-Clause
Title: libssh2_session_handshake_callbacks
Section: 3
Source: libssh2
See-also:
  - libssh2_session_callback_set2(3)
  - libssh2_session_block_directions(3)
  - libssh2_session_handshake(3)
---

# NAME

libssh2_session_handshake_callbacks - negotiate SSH on an application transport

# SYNOPSIS

~~~c
#include <libssh2.h>

int libssh2_session_handshake_callbacks(LIBSSH2_SESSION *session,
                                        libssh2_send_callback *send_callback,
                                        libssh2_recv_callback *recv_callback);
~~~

# DESCRIPTION

Supply both transport callbacks on a fresh session. Pass the same functions
when resuming. The callbacks receive LIBSSH2_INVALID_SOCKET and a pointer to
a call-local copy of the abstract pointer captured at admission. Replacing
that pointer inside a callback or changing the session abstract later leaves
the transport context bound to the original object. The application owns
the transport and its lifetime, including readiness, cancellation and closure.
Keep the callbacks and their context alive until session teardown finishes.
Serialize operations on a session and call the library outside its callbacks.

Callbacks return the byte count, or -EAGAIN when blocked. A receive count of
zero signals EOF. A fatal send error terminates writes on this transport.
On LIBSSH2_ERROR_EAGAIN, inspect *libssh2_session_block_directions(3)*, wait
using the application's transport and deadline, then resume the same operation
with its original arguments and buffers.

Callback mode selects nonblocking operations for the lifetime of the session.
Attempts to enable session or channel blocking leave it disabled and record
LIBSSH2_ERROR_BAD_USE in *libssh2_session_last_errno(3)*. The same error is
recorded on attempts to change the banner or either callback, start a native handshake,
create a local authentication agent or poll a callback channel or listener.
The callback setter returns NULL on refusal and *libssh2_poll(3)* returns -1.

# RETURN VALUE

Returns zero after negotiation, LIBSSH2_ERROR_EAGAIN while negotiation is
pending, or a negative error. After successful or terminal negotiation,
repeated calls return the saved outcome. Missing transport callbacks, an
existing local agent handle, and switching a socket session to callback mode
return LIBSSH2_ERROR_BAD_USE.

When a complete, well-formed initial SSH_MSG_KEXINIT offers no common method,
the callback handshake returns LIBSSH2_ERROR_METHOD_NONE. Malformed input and
subsequent exchange failures retain their terminal key exchange errors.
