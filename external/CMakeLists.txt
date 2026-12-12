
message(STATUS "Checking submodules")
check_submodule(CLI11)
check_submodule(cpr)
check_submodule(nlohmann_json)
check_submodule(oxen-libquic)
check_submodule(oxen-mq)
check_submodule(session-sqlite)
if(HTTPS_BACKEND_UWEBSOCKETS)
    check_submodule(uWebSockets)
endif()
if(HTTPS_BACKEND_H2O)
    check_submodule(h2o)
endif()


session_dep(libsodium 1.0.18)

# oxen-mq takes libzmq through session-deps itself when built from the submodule below, and by
# default gets the static copy: every libzmq release through 4.3.5 can abort on a heartbeat timer
# firing for a connection that died while its receive pipe was full, and only session-deps' copy
# carries the fix (see deps/libzmq.cmake there).  oxenmq enables heartbeats on every connection, so
# a busy node hits this in production.  A system liboxenmq (1.3.2 and later, the floor below) bundles
# a copy of its own.  This is a default rather than forced so that a system libzmq known to carry
# the fix can be chosen with -DBUILD_STATIC_libzmq=OFF.
option(BUILD_STATIC_libzmq "Build oxen-mq against session-deps' static libzmq rather than a system one" ON)
if(HTTPS_BACKEND_UWEBSOCKETS OR HTTPS_BACKEND_H2O)
    # Only uSockets and H2O want OpenSSL; everything else TLS-related here is gnutls.  A static
    # build gets session-deps' OpenSSL, whose archives have everything but the public API hidden so
    # that its copy of the CRYPTOGAMS assembly cannot collide with gnutls's (see deps/libssl.cmake
    # there).
    session_dep(libssl 3 WITH libcrypto)
endif()
if(HTTPS_BACKEND_H2O)
    # H2O always links zlib (for gzip response compression), and we build it with zstd as well.
    session_dep(zlib 1.2.11)
    session_dep(libzstd 1.4.0)
endif()
session_dep(libcurl 7.68)

# Already pulled in by liboxenquic and the gnutls flavour of libcurl; declared here because we use
# it directly for certificate generation.
session_dep(gnutls 3.6)

# Always built from session-deps rather than taken from the system: every release through 1.0.10
# busy-waits for the whole of each TLS handshake in epoll mode, and session-deps carries the patch
# for it (see deps/libmicrohttpd.cmake there).  The version is a security floor, not an API one:
# 1.0.7/1.0.8 fixed crashes and out-of-bounds writes in the request parser that anyone able to
# reach the HTTPS port can trigger.
if(HTTPS_BACKEND_MICROHTTPD)
    set(BUILD_STATIC_libmicrohttpd ON)
    session_dep(libmicrohttpd 1.0.8)
endif()

# oxenss/http drives curl from libquic's event loop, so it needs libevent itself rather than just
# inheriting it from libquic (which isn't built at all when a system liboxenquic is used).
session_dep(libevent_core 2.1)


# oxenc and oxen-logging come from libquic's submodules: libquic pulls them in anyway, and a second
# copy here would only be a second thing to keep in sync.
if(NOT TARGET oxenc::oxenc)
    sessiondep_or_submodule(liboxenc 1.5.0 oxen-libquic/external/oxen-encoding oxenc::oxenc)
endif()

# oxen::logging, with matching fmt/spdlog targets.  This can't go through sessiondep_or_submodule
# because oxen-logging's public headers expose fmt types, which a system liboxen-logging's .pc file
# doesn't pull in; load.cmake resolves that for us.  It doesn't know about our submodule/static
# options, though, so translate those for it.
option(DEPS_FORCE_liboxen-logging_SUBMODULE "force using liboxen-logging submodule" OFF)
if(BUILD_STATIC_DEPS OR DEPS_FORCE_SUBMODULE OR DEPS_FORCE_liboxen-logging_SUBMODULE)
    set(OXEN_LOGGING_FORCE_SUBMODULES ON)
endif()
include(oxen-libquic/external/oxen-logging/cmake/load.cmake)

set(LIBQUIC_BUILD_TESTS OFF CACHE BOOL "")
# 1.14.0 is the first release that withdraws timed-out requests that were never sent.  That is a
# change of behaviour rather than of API, so an older libquic would still build, but would leave
# us queueing duplicate data for slow peers.
sessiondep_or_submodule(liboxenquic 1.14.0 oxen-libquic oxen::quic)

# 1.3.2 is the first release carrying the fixed libzmq and the proxy deadlock fix.
sessiondep_or_submodule(liboxenmq 1.3.2 oxen-mq oxenmq::oxenmq)

set(JSON_MultipleHeaders ON CACHE BOOL "") # Allows multi-header nlohmann use
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(JSON_Diagnostics ON CACHE BOOL "")
endif()
sessiondep_or_submodule(nlohmann_json 3.11.0 nlohmann_json nlohmann_json::nlohmann_json)

sessiondep_or_submodule(CLI11 2.2.0 CLI11 CLI11::CLI11)


if(HTTPS_BACKEND_UWEBSOCKETS)
# uSockets doesn't really have a proper build system (just a very simple Makefile) so build it
# ourselves.
file(GLOB usockets_src CONFIGURE_DEPENDS
    uWebSockets/uSockets/src/*.c
    uWebSockets/uSockets/src/eventing/*.c
    uWebSockets/uSockets/src/crypto/*.c
    uWebSockets/uSockets/src/crypto/*.cpp)
file(COPY uWebSockets/uSockets/src/libusockets.h DESTINATION uWebSockets)
add_library(uSockets STATIC EXCLUDE_FROM_ALL ${usockets_src})
target_include_directories(uSockets PRIVATE uWebSockets/uSockets/src)
target_compile_definitions(uSockets PRIVATE LIBUS_USE_OPENSSL)
target_compile_features(uSockets PRIVATE c_std_11 cxx_std_17)
target_link_libraries(uSockets sessiondep::libssl sessiondep::libcrypto)

# The uWebSockets C++ layer is header-only but isn't actually prefixed in the repository itself, but
# rather only on install (which, as above, is just a very simple Makefile).  This is unfortunate
# because it means that we can't use `#include <uWebSockets/App.h>` directly with the repo; so
# instead we emulate the installation process into the build directory and include it (with the
# prefix) from there.
file(COPY uWebSockets/src/ DESTINATION uWebSockets/uWebSockets FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp")
add_library(uWebSockets INTERFACE)
target_include_directories(uWebSockets SYSTEM INTERFACE ${CMAKE_CURRENT_BINARY_DIR}/uWebSockets)
target_link_libraries(uWebSockets INTERFACE uSockets)
target_compile_definitions(uWebSockets INTERFACE UWS_HTTPRESPONSE_NO_WRITEMARK UWS_NO_ZLIB)
endif()

if(HTTPS_BACKEND_H2O)
# H2O's own CMakeLists can't be used with add_subdirectory: it finds OpenSSL and zlib itself at
# configure time, before a static build has produced session-deps' copies, and it switches some
# features on just because their libraries happen to be installed (wslay and libcap have no switch
# to turn them off).  So, as with uSockets, we build the library ourselves.  The source list is
# taken from H2O's CMakeLists, so that an H2O update brings its own file changes with it; we build
# the evloop flavour (H2O's own event loop rather than libuv) with zstd, without the quicly tracer
# (which needs a header generated by a perl script), and with nothing auto-detected.
file(READ h2o/CMakeLists.txt h2o_cmakelists)
if(NOT h2o_cmakelists MATCHES "SET\\(LIB_SOURCE_FILES([^)]*)\\)")
    message(FATAL_ERROR "Could not find LIB_SOURCE_FILES in h2o/CMakeLists.txt")
endif()
string(REGEX MATCHALL "(lib|deps)/[^ \t\r\n]+\\.c" h2o_lib_sources "${CMAKE_MATCH_1}")
list(LENGTH h2o_lib_sources h2o_lib_source_count)
if(h2o_lib_source_count LESS 100)
    message(FATAL_ERROR "Found only ${h2o_lib_source_count} sources in h2o's LIB_SOURCE_FILES; has its CMakeLists changed format?")
endif()
list(APPEND h2o_lib_sources lib/handler/compress/zstd.c)
list(TRANSFORM h2o_lib_sources PREPEND h2o/)

add_library(h2o STATIC EXCLUDE_FROM_ALL ${h2o_lib_sources})
set_target_properties(h2o PROPERTIES C_STANDARD 99 C_EXTENSIONS OFF)
target_include_directories(h2o
    SYSTEM PUBLIC
    h2o/include
    h2o/deps/picotls/include
    h2o/deps/quicly/include
    PRIVATE
    h2o/deps/cloexec
    h2o/deps/golombset
    h2o/deps/hiredis
    h2o/deps/libgkc
    h2o/deps/libyrmcds
    h2o/deps/klib
    h2o/deps/neverbleed
    h2o/deps/picohttpparser
    h2o/deps/picotls/deps/cifra/src/ext
    h2o/deps/picotls/deps/cifra/src
    h2o/deps/picotls/deps/micro-ecc
    h2o/deps/yaml/include
    h2o/deps/yoml)
# H2O_USE_LIBUV changes the layout of H2O's public structs, so everything including its headers
# must agree on it.
target_compile_definitions(h2o
    PUBLIC H2O_USE_LIBUV=0
    PRIVATE _GNU_SOURCE H2O_USE_ZSTD=1 H2O_ROOT="${CMAKE_INSTALL_PREFIX}")
# H2O is not written to build cleanly under -Wall, and its warnings are not ours to fix.
target_compile_options(h2o PRIVATE -w)
find_package(Threads REQUIRED)
target_link_libraries(h2o
    PUBLIC
    sessiondep::libssl
    sessiondep::libcrypto
    sessiondep::zlib
    sessiondep::libzstd
    Threads::Threads
    m
    ${CMAKE_DL_LIBS})
endif()


# cpr configuration.  Ideally we'd just do this via add_subdirectory, but cpr's cmake drags in a
# pile of options and its own curl handling, and this is fairly simple to build.
file(GLOB cpr_sources CONFIGURE_DEPENDS cpr/cpr/*.cpp)
file(READ cpr/CMakeLists.txt cpr_cmakelists_txt)
if(NOT cpr_cmakelists_txt MATCHES "project\\(cpr VERSION ([0-9]+)\\.([0-9]+)\\.([0-9]+) LANGUAGES CXX\\)")
    message(FATAL_ERROR "Failed to detect cpr version")
endif()
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/include/cpr)
set(cpr_VERSION_MAJOR "${CMAKE_MATCH_1}")
set(cpr_VERSION_MINOR "${CMAKE_MATCH_2}")
set(cpr_VERSION_PATCH "${CMAKE_MATCH_3}")
set(cpr_VERSION "${cpr_VERSION_MAJOR}.${cpr_VERSION_MINOR}.${cpr_VERSION_PATCH}")
set(cpr_VERSION_NUM "(${cpr_VERSION_MAJOR} * 0x10000 + ${cpr_VERSION_MINOR} * 0x100 + ${cpr_VERSION_PATCH})")
configure_file("cpr/cmake/cprver.h.in" "${CMAKE_CURRENT_BINARY_DIR}/include/cpr/cprver.h")

add_library(cpr STATIC EXCLUDE_FROM_ALL ${cpr_sources})
target_link_libraries(cpr PUBLIC sessiondep::libcurl)
target_include_directories(cpr PUBLIC cpr/include "${CMAKE_CURRENT_BINARY_DIR}/include")
target_compile_definitions(cpr PUBLIC CPR_CURL_NOSIGNAL)
add_library(cpr::cpr ALIAS cpr)


option(USE_JEMALLOC "Link to jemalloc for memory allocations, if found" ON)
add_library(jemalloc INTERFACE)
add_library(jemalloc::jemalloc ALIAS jemalloc)
if(USE_JEMALLOC AND NOT BUILD_STATIC_DEPS)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(JEMALLOC jemalloc IMPORTED_TARGET)
  if(JEMALLOC_FOUND)
    target_link_libraries(jemalloc INTERFACE PkgConfig::JEMALLOC)
  endif()
endif()


# 3.37 is required for STRICT tables (state_kv); RETURNING, which we also use, arrived in 3.35.
# Anything older falls back to a static sqlite3mc, which is a regular sqlite3 with encryption bolted
# on that we simply don't use.
session_dep(sqlite3 3.37.0)

# session-sqlite would build its own sqlite3mc given the chance; hand it ours instead so that a
# system sqlite3 gets used where there is a new enough one.  SESSION_EXTERNAL_SQLITE_MC stays off
# deliberately: it only enables session-sqlite's encryption support, which we don't use, and it
# would not be true when the system sqlite3 was picked.
set(SESSION_SQLITE_BUILD_SQLITE3MC OFF CACHE BOOL "" FORCE)
add_library(SQLite::SQLite3 INTERFACE IMPORTED GLOBAL)
set_target_properties(SQLite::SQLite3 PROPERTIES INTERFACE_LINK_LIBRARIES sessiondep::sqlite3)

add_subdirectory(session-sqlite EXCLUDE_FROM_ALL)
