// SPDX-License-Identifier: MulanPSL-2.0
#ifndef TEST_NETWORK_FILES_MOCK_H
#define TEST_NETWORK_FILES_MOCK_H

// Define the replacement after libc declares its fortified openat wrapper.
#ifdef NETWORK_FILES_TEST_OPENAT
#include <fcntl.h>
#define openat NetworkTestOpenat
#endif

#ifndef __cplusplus
#include <stdbool.h>
#endif
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct HostnameOpenMock {
    int writeError;
    int writeFlags;
    int readFlags;
    unsigned int calls;
};
extern struct HostnameOpenMock g_hostnameOpen;
extern int g_etcOpenFlags;
int NetworkTestOpenat(int dirfd, const char *name, int flags, ...);
extern size_t g_appendCalls;
extern size_t g_failAppendAt;
extern bool g_readOnly;
extern const char *USERNS_REMAP;
extern ino_t g_failReadInode;
extern ino_t g_failCloseInode;

#ifdef __cplusplus
}
#endif
#endif
