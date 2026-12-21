dnl Copyright (C) The libssh2 project and its contributors.
dnl
dnl SPDX-License-Identifier: BSD-3-Clause
dnl

dnl AC_PREREQ(2.59)
AC_INIT([libssh2],[-],[libssh2-devel@lists.haxx.se])
AC_CONFIG_MACRO_DIR([m4])
AC_CONFIG_SRCDIR([src])
AC_CONFIG_HEADERS([src/libssh2_config.h])
AC_REQUIRE_AUX_FILE([tap-driver.sh])
AM_MAINTAINER_MODE
m4_ifdef([AM_SILENT_RULES], [AM_SILENT_RULES([yes])])

dnl SED is needed by some of the tools
AC_PATH_PROG(SED, sed, sed-was-not-found-by-configure,
             $PATH:/usr/bin:/usr/local/bin)
AC_SUBST(SED)

if test "x$SED" = "xsed-was-not-found-by-configure"; then
  AC_MSG_WARN([sed was not found, this may ruin your chances to build fine])
fi

dnl figure out the libssh2 version
LIBSSH2_VERSION=`$SED -ne 's/^#define LIBSSH2_VERSION *"\(.*\)"/\1/p' ${srcdir}/include/libssh2.h`
AM_INIT_AUTOMAKE
AC_MSG_CHECKING([libssh2 version])
AC_MSG_RESULT($LIBSSH2_VERSION)

AC_SUBST(LIBSSH2_VERSION)

dnl Check for the OS.
dnl Daniel's note: this should not be necessary and we need to work to
dnl get this removed.
AC_CANONICAL_HOST
case "$host" in
  *-mingw*)
    LIBS="$LIBS -lws2_32"
    ;;
  *darwin*)
    ;;
  *hpux*)
    ;;
  *osf*)
    CFLAGS="$CFLAGS -D_POSIX_PII_SOCKET"
    ;;
  *)
    ;;
esac

dnl Our configure and build reentrant settings
CURL_CONFIGURE_REENTRANT

dnl Some systems (Solaris?) have socket() in -lsocket.
AC_SEARCH_LIBS(socket, socket)

dnl Solaris has inet_addr() in -lnsl.
AC_SEARCH_LIBS(inet_addr, nsl)

AC_SUBST(LIBS)

AC_PROG_CC
AC_PROG_CXX
AC_PROG_INSTALL
AC_PROG_LN_S
AC_PROG_MAKE_SET
AC_PATH_PROGS(SSHD, [sshd], [],
  [$PATH$PATH_SEPARATOR/usr/libexec$PATH_SEPARATOR]dnl
  [/usr/sbin$PATH_SEPARATOR/usr/etc$PATH_SEPARATOR/etc])
AM_CONDITIONAL(SSHD, test -n "$SSHD")
m4_ifdef([LT_INIT],
[
LT_INIT([win32-dll])
],[
AC_LIBTOOL_WIN32_DLL
AC_PROG_LIBTOOL
])
AC_C_BIGENDIAN

LT_LANG([Windows Resource])

dnl check for windows.h
case $host in
  *-*-msys | *-*-cygwin* | *-*-cegcc*)
    dnl These are POSIX-like systems using BSD-like sockets API.
    ;;
  *)
    AC_CHECK_HEADERS([windows.h], [have_windows_h=yes], [have_windows_h=no])
    ;;
esac

libssh2_cv_winuwp='no'
if test "x$have_windows_h" = "xyes"; then
  case "$CPPFLAGS" in
    *-DWINSTORECOMPAT*) libssh2_cv_winuwp='yes';;
  esac
fi

dnl check for how to do large files
AC_SYS_LARGEFILE

dnl Perl
AC_PATH_PROG(PERL, perl,, $PATH:/usr/local/bin/perl:/usr/bin/:/usr/local/bin)
AC_SUBST(PERL)
AM_CONDITIONAL(PERL, test -n "$PERL")

dnl **********************************************************************
dnl Check whether to build documentation
dnl **********************************************************************

AC_MSG_CHECKING([whether to build documentation])
AC_ARG_ENABLE(docs,
AS_HELP_STRING([--enable-docs],[Enable documentation (default)])
AS_HELP_STRING([--disable-docs],[Disable documentation]),
[ case "$enableval" in
  no)
    AC_MSG_RESULT(no)
    BUILD_DOCS=0
    ;;
  *)
    AC_MSG_RESULT(yes)
    BUILD_DOCS=1
    ;;
  esac ],
    AC_MSG_RESULT(yes)
    BUILD_DOCS=1
)
if test -z "$PERL" -a "x$BUILD_DOCS" != "x0"; then
  AC_MSG_WARN([perl was not found. Cannot build documentation.])
  BUILD_DOCS=0
fi

dnl set variable for use in automakefile(s)
AM_CONDITIONAL(BUILD_DOCS, test x"$BUILD_DOCS" = x1)

dnl Crypto backends

found_crypto=none
found_crypto_str=""
crypto_errors=""

AC_ARG_WITH([crypto],
  AS_HELP_STRING([--with-crypto=auto|openssl|libgcrypt|mbedtls|wincng|wolfssl],
    [Select crypto backend (default: auto)]),
  use_crypto=$withval,
  use_crypto=auto
)

case "${use_crypto}" in
  auto|openssl|libgcrypt|mbedtls|wincng|wolfssl)
    LIBSSH2_CHECK_CRYPTO([openssl])
    LIBSSH2_CHECK_CRYPTO([libgcrypt])
    LIBSSH2_CHECK_CRYPTO([mbedtls])
    LIBSSH2_CHECK_CRYPTO([wincng])
    LIBSSH2_CHECK_CRYPTO([wolfssl])
    ;;
  yes|"")
    crypto_errors="No crypto backend specified."
    ;;
  *)
    crypto_errors="Unknown crypto backend '${use_crypto}' specified."
    ;;
esac

if test "$found_crypto" = "none"; then
  crypto_errors="${crypto_errors}
Specify --with-crypto=\$backend and/or the necessary library search prefix.

Known crypto backends: auto, openssl, libgcrypt, mbedtls, wincng, wolfssl"
  AS_MESSAGE([ERROR: ${crypto_errors}])
else
  test "$found_crypto_str" = "" && found_crypto_str="$found_crypto"
fi

dnl ECDSA support with WinCNG
AC_ARG_ENABLE(ecdsa-wincng,
  AS_HELP_STRING([--enable-ecdsa-wincng],
    WinCNG ECDSA support (requires Windows 10 or newer)),
  [wincng_ecdsa=$enableval])
if test "$wincng_ecdsa" = yes; then
  AC_DEFINE(LIBSSH2_ECDSA_WINCNG, 1, [Enable WinCNG ECDSA support])
else
  wincng_ecdsa=no
fi

dnl libz

AC_ARG_WITH([libz],
  AS_HELP_STRING([--with-libz],[Use libz for compression]),
  use_libz=$withval,
  use_libz=auto)

found_libz=no
libz_errors=""

if test "$use_libz" != no; then
  LIBSSH2_HAVE_LINKFLAGS([z], [], [#include <zlib.h>])
  if test "$ac_cv_libz" != yes; then
    if test "$use_libz" = auto; then
      AC_MSG_NOTICE([Cannot find libz, disabling compression])
      found_libz="disabled; no libz found"
    else
      libz_errors="No libz found.
Try --with-libz-prefix=PATH if you know that you have it."
      AS_MESSAGE([ERROR: $libz_errors])
    fi
  else
    AC_DEFINE(LIBSSH2_HAVE_ZLIB, 1, [Compile in zlib support])
    case $host in
      dnl Android does not provide zlib.pc
      *-*-android*) ;;
      *) LIBSSH2_PC_REQUIRES_PRIVATE="$LIBSSH2_PC_REQUIRES_PRIVATE${LIBSSH2_PC_REQUIRES_PRIVATE:+,}zlib";;
    esac
    found_libz="yes"
  fi
fi

AC_SUBST(LIBSSH2_PC_REQUIRES_PRIVATE)

LIBSSH2_CFLAG_EXTRAS=""

LIBSSH2_CHECK_OPTION_WERROR

dnl ************************************************************
dnl option to switch on compiler debug options
dnl
AC_MSG_CHECKING([whether to enable pedantic and debug compiler options])
AC_ARG_ENABLE(debug,
AS_HELP_STRING([--enable-debug],[Enable pedantic and debug options])
AS_HELP_STRING([--disable-debug],[Disable debug options]),
[ case "$enable_debug" in
  no)
    AC_MSG_RESULT(no)
    CPPFLAGS="$CPPFLAGS -DNDEBUG"
    ;;
  *)
    AC_MSG_RESULT(yes)
    enable_debug=yes
    CPPFLAGS="$CPPFLAGS -DLIBSSH2DEBUG"
    CFLAGS="$CFLAGS -g"

    dnl set compiler "debug" options to become more picky, and remove
    dnl optimize options from CFLAGS
    CURL_CC_DEBUG_OPTS
    ;;
  esac ],
    enable_debug=no
    AC_MSG_RESULT(no)
)

AC_SUBST(LIBSSH2_CFLAG_EXTRAS)

dnl ************************************************************
dnl Enable hiding of internal symbols in library to reduce its size and
dnl speed dynamic linking of applications.  This currently is only supported
dnl on gcc >= 4.0 and SunPro C.
dnl
AC_MSG_CHECKING([whether to enable hidden symbols in the library])
AC_ARG_ENABLE(hidden-symbols,
AS_HELP_STRING([--enable-hidden-symbols],[Hide internal symbols in library])
AS_HELP_STRING([--disable-hidden-symbols],[Leave all symbols with default visibility in library (default)]),
[ case "$enableval" in
  no)
    AC_MSG_RESULT(no)
    ;;
  *)
    AC_MSG_CHECKING([whether $CC supports it])
    if test "$GCC" = yes; then
      if $CC --help --verbose 2>&1 | grep fvisibility= > /dev/null; then
        AC_MSG_RESULT(yes)
        AC_DEFINE(LIBSSH2_API, [__attribute__ ((visibility ("default")))], [to make a symbol visible])
        CFLAGS="$CFLAGS -fvisibility=hidden"
      else
         AC_MSG_RESULT(no)
       fi
    else
      dnl Test for SunPro cc
      if $CC 2>&1 | grep flags >/dev/null && $CC -flags | grep xldscope= >/dev/null; then
        AC_MSG_RESULT(yes)
        AC_DEFINE(LIBSSH2_API, [__global], [to make a symbol visible])
        CFLAGS="$CFLAGS -xldscope=hidden"
      else
        AC_MSG_RESULT(no)
      fi
    fi
    ;;
  esac ],
    AC_MSG_RESULT(no)
)

dnl Build without deprecated APIs?
AC_ARG_ENABLE([deprecated],
  [AS_HELP_STRING([--disable-deprecated], [Build without deprecated APIs @<:@default=no@:>@])],
[ case "$enableval" in
  *)
    with_deprecated="no"
    CPPFLAGS="$CPPFLAGS -DLIBSSH2_NO_DEPRECATED"
    ;;
  esac ],
    [with_deprecated="yes"]
)

dnl build with Windows Unicode?
want_winuni="no"
if test "x$have_windows_h" = "xyes"; then
  if test "$libssh2_cv_winuwp" = "yes"; then
    want_winuni="yes"
  else
    AC_MSG_CHECKING([whether to enable Windows Unicode (Windows native builds only)])
    AC_ARG_ENABLE(windows-unicode,
AS_HELP_STRING([--enable-windows-unicode],[Enable Windows Unicode])
AS_HELP_STRING([--disable-windows-unicode],[Disable Windows Unicode (default)]),
    [ case "$enableval" in
      yes)
        want_winuni="yes"
        AC_MSG_RESULT([yes])
        ;;
      *)
        AC_MSG_RESULT([no])
        ;;
      esac ],
        AC_MSG_RESULT([no])
    )
  fi

  if test "$want_winuni" = "yes"; then
    CPPFLAGS="${CPPFLAGS} -DUNICODE -D_UNICODE"
  fi
fi

dnl Run container tests?
AC_ARG_ENABLE([docker-tests],
  [AS_HELP_STRING([--disable-docker-tests],
    [Do not run tests requiring container])],
  [run_docker_tests=no], [run_docker_tests=yes])
AM_CONDITIONAL([RUN_DOCKER_TESTS], [test "x$run_docker_tests" != "xno"])

dnl Run sshd tests?
AC_ARG_ENABLE([sshd-tests],
  [AS_HELP_STRING([--disable-sshd-tests],
    [Do not run tests requiring sshd])],
  [run_sshd_tests=no], [run_sshd_tests=yes])
AM_CONDITIONAL([RUN_SSHD_TESTS], [test "x$run_sshd_tests" != "xno"])

dnl Build example applications?
AC_MSG_CHECKING([whether to build example applications])
AC_ARG_ENABLE([examples-build],
AS_HELP_STRING([--enable-examples-build], [Build example applications (this is the default)])
AS_HELP_STRING([--disable-examples-build], [Do not build example applications]),
[ case "$enableval" in
  no | false)
    build_examples='no'
    ;;
  *)
    build_examples='yes'
    ;;
  esac ],
    [build_examples='yes']
)
AC_MSG_RESULT($build_examples)
AM_CONDITIONAL([BUILD_EXAMPLES], [test "x$build_examples" != "xno"])

dnl Build OSS fuzzing targets?
AC_ARG_ENABLE([ossfuzzers],
  [AS_HELP_STRING([--enable-ossfuzzers],
    [Whether to generate the fuzzers for OSS-Fuzz])],
  [have_ossfuzzers=yes], [have_ossfuzzers=no])
AM_CONDITIONAL([USE_OSSFUZZERS], [test "x$have_ossfuzzers" = "xyes"])

dnl Set the correct flags for the given fuzzing engine.
AC_SUBST([LIB_FUZZING_ENGINE])
AM_CONDITIONAL([USE_OSSFUZZ_FLAG], [test "x$LIB_FUZZING_ENGINE" = "x-fsanitize=fuzzer"])
AM_CONDITIONAL([USE_OSSFUZZ_STATIC], [test -f "$LIB_FUZZING_ENGINE"])

dnl Checks for header files.
AC_CHECK_HEADERS([unistd.h sys/uio.h])
AC_CHECK_HEADERS([sys/select.h sys/ioctl.h])
AC_CHECK_HEADERS([arpa/inet.h netinet/in.h])
AC_CHECK_HEADERS([sys/un.h])

case $host in
  *darwin*|*interix*)
    dnl poll() does not work on these platforms
    dnl Interix: "does provide poll(), but the implementing developer must
    dnl have been in a bad mood, because poll() only works on the /proc
    dnl filesystem here"
    dnl macOS poll() has funny behaviors, like:
    dnl not being able to do poll on no fildescriptors (10.3?)
    dnl not being able to poll on some files (like anything in /dev)
    dnl not having reliable timeout support
    dnl inconsistent return of POLLHUP where other implementations give POLLIN
    AC_MSG_NOTICE([poll use is disabled on this platform])
    ;;
  *)
    AC_CHECK_FUNCS(poll)
    ;;
esac

if test "x$have_windows_h" != "xyes"; then

  dnl Check for memset_s()
  libssh2_cv_func_memset_s="no"
  AC_MSG_CHECKING([if memset_s can be linked])
  AC_LINK_IFELSE([
    AC_LANG_FUNC_LINK_TRY([memset_s])
  ],[
    AC_MSG_RESULT([yes])
    AC_MSG_CHECKING([if memset_s is compilable])
    AC_COMPILE_IFELSE([
      AC_LANG_PROGRAM([[
        #include <string.h>
      ]],[[
        (void)memset_s;
      ]])
    ],[
      AC_MSG_RESULT([yes])
      libssh2_cv_func_memset_s="yes"
      AC_DEFINE_UNQUOTED(HAVE_MEMSET_S, 1,
        [Define to 1 if you have the memset_s function.])
    ],[
      AC_MSG_RESULT([no])
    ])
  ],[
    AC_MSG_RESULT([no])
  ])

  if test "$libssh2_cv_func_memset_s" = "no"; then
    AC_CHECK_FUNCS(explicit_bzero)
    if test "$curl_cv_func_explicit_bzero" = "no"; then
      AC_CHECK_FUNCS([memset_explicit])
    fi
  fi
fi

dnl Checks for typedefs, structures, and compiler characteristics.
AC_C_CONST

CURL_CHECK_NONBLOCKING_SOCKET

CURL_CONVERT_INCLUDE_TO_ISYSTEM

missing_required_deps=0

if test "${libz_errors}" != ""; then
  AS_MESSAGE([ERROR: ${libz_errors}])
  missing_required_deps=1
fi

if test "$found_crypto" = "none"; then
  AS_MESSAGE([ERROR: ${crypto_errors}])
  missing_required_deps=1
fi

if test $missing_required_deps = 1; then
  AC_MSG_ERROR([Required dependencies are missing.])
fi

AM_CONDITIONAL([HAVE_WINDRES],
  [test "x$have_windows_h" = "xyes" && test "x${enable_shared}" = "xyes" && test -n "${RC}"])

AM_CONDITIONAL([HAVE_LIB_STATIC], [test "x$enable_static" != "xno"])

dnl Configure parameters

dnl Append crypto lib
if   test "$found_crypto" = "openssl"; then
  dnl Pull in code from static libcrypto to check for a pthread dependency.
  AC_CACHE_CHECK([for extra flags to link libcrypto],
    [libssh2_cv_libcrypto_flags], [
    libssh2_save_LIBS="$LIBS"
    libssh2_cv_libcrypto_flags=unknown
    for flag in '' -pthread; do
      LIBS="$libssh2_save_LIBS $LIBSSL $LIBZ $flag"
      AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include <openssl/evp.h>]],
        [[EVP_MD_CTX_free(EVP_MD_CTX_new());]])], [
        libssh2_cv_libcrypto_flags=${flag:-none}
        break
      ])
    done
    LIBS="$libssh2_save_LIBS"
  ])
  if test "$libssh2_cv_libcrypto_flags" = "-pthread"; then
    LDFLAGS="$LDFLAGS -pthread"
  fi
  LIBS="${LIBS} ${LTLIBSSL}"
elif test "$found_crypto" = "wolfssl"; then
  LIBS="${LIBS} ${LTLIBWOLFSSL}"
elif test "$found_crypto" = "libgcrypt"; then
  LIBS="${LIBS} ${LTLIBGCRYPT}"
elif test "$found_crypto" = "wincng"; then
  LIBS="${LIBS} ${LTLIBBCRYPT}"
elif test "$found_crypto" = "mbedtls"; then
  LIBS="${LIBS} ${LTLIBMBEDCRYPTO}"
fi

LIBS="${LIBS} ${LTLIBZ}"

LIBSSH2_PC_LIBS_PRIVATE=$LIBS
AC_SUBST(LIBSSH2_PC_LIBS_PRIVATE)

dnl merge the pkg-config private fields into public ones when static-only
if test "x$enable_shared" = "xyes"; then
  LIBSSH2_PC_REQUIRES=
  LIBSSH2_PC_LIBS=
else
  LIBSSH2_PC_REQUIRES=$LIBSSH2_PC_REQUIRES_PRIVATE
  LIBSSH2_PC_LIBS=$LIBSSH2_PC_LIBS_PRIVATE
fi
AC_SUBST(LIBSSH2_PC_REQUIRES)
AC_SUBST(LIBSSH2_PC_LIBS)

AC_CONFIG_FILES([
  Makefile
  src/Makefile
  tests/Makefile
  tests/ossfuzz/Makefile
  example/Makefile
  docs/Makefile
  libssh2.pc
])
AC_OUTPUT

AC_MSG_NOTICE([summary of build options:

  version:             ${LIBSSH2_VERSION}
  Host type:           ${host}
  Install prefix:      ${prefix}
  Compiler:            ${CC}
  Compiler flags:      ${CFLAGS}
  Library types:       Shared=${enable_shared}, Static=${enable_static}
  Crypto library:      ${found_crypto_str}
  WinCNG ECDSA:        $wincng_ecdsa
  zlib compression:    ${found_libz}
  Deprecated APIs:     $with_deprecated
  Debug build:         $enable_debug
  Build examples:      $build_examples
  Run container tests: $run_docker_tests
  Run sshd tests:      $run_sshd_tests
  Path to sshd:        $ac_cv_path_SSHD (only for self-tests)
])
