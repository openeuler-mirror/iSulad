// SPDX-License-Identifier: MulanPSL-2.0
#ifndef TEST_IMAGE_OCI_OCI_LOAD_LOAD_IOCTL_MOCK_H
#define TEST_IMAGE_OCI_OCI_LOAD_LOAD_IOCTL_MOCK_H

#include <sys/ioctl.h>

// Only oci_load.c uses the mock. FICLONE always takes a source file descriptor.
#ifdef __cplusplus
extern "C" {
#else
#define ioctl LoadCloneIoctl
#endif

int LoadCloneIoctl(int dst, unsigned long request, int src);

#ifdef __cplusplus
}
#endif
#endif
