// SPDX-License-Identifier: MulanPSL-2.0
#include "network_files_mock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "isulad_config.h"
#include "utils_fs.h"
#include "buffer.h"
#include "isula_libutils/json_common.h"

struct HostnameOpenMock g_hostnameOpen;
int g_etcOpenFlags = 0;

int NetworkTestOpenat(int dirfd, const char *name, int flags, ...)
{
    mode_t mode = 0;

    if ((flags & O_CREAT) != 0) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    if (strcmp(name, "etc") == 0) {
        g_etcOpenFlags = flags;
    }
    if (g_hostnameOpen.writeError != 0 && strcmp(name, "hostname") == 0) {
        g_hostnameOpen.calls++;
        if ((flags & O_ACCMODE) == O_RDWR) {
            g_hostnameOpen.writeFlags = flags;
            errno = g_hostnameOpen.writeError;
            return -1;
        }
        g_hostnameOpen.readFlags = flags;
    }
    return openat(dirfd, name, flags, mode);
}

bool g_readOnly = false;
const char *USERNS_REMAP = NULL;
ino_t g_failReadInode = 0;
ino_t g_failCloseInode = 0;

bool util_check_readonly_fs(const char *path)
{
    (void)path;
    return g_readOnly;
}

char *conf_get_isulad_userns_remap(void)
{
    return USERNS_REMAP == NULL ? NULL : strdup(USERNS_REMAP);
}

// Supply a complete line before EIO so a partial rewrite would change the file.
static ssize_t fail_read(void *cookie, char *buf, size_t len)
{
    static const char line[] = "#\n";
    const size_t line_len = sizeof(line) - 1;
    bool *first = cookie;

    if (*first && len >= line_len) {
        *first = false;
        memcpy(buf, line, line_len);
        return (ssize_t)line_len;
    }
    errno = EIO;
    return -1;
}

FILE *network_test_fdopen(int fd, const char *mode)
{
    struct stat st = { 0 };
    cookie_io_functions_t io = { .read = fail_read };
    static bool first = false;
    FILE *fp = NULL;

    if (g_failReadInode == 0 || fstat(fd, &st) != 0 || st.st_ino != g_failReadInode) {
        return fdopen(fd, mode);
    }
    first = true;
    fp = fopencookie(&first, "r", io);
    if (fp != NULL) {
        close(fd);
    }
    return fp;
}

// Release the real descriptor even when simulating a delayed write error.
static bool fail_close(int fd)
{
    struct stat st = { 0 };

    return g_failCloseInode != 0 && fd >= 0 && fstat(fd, &st) == 0 && st.st_ino == g_failCloseInode;
}

int network_test_close(int fd)
{
    bool fail = fail_close(fd);
    int ret = close(fd);

    if (fail && ret == 0) {
        errno = EIO;
        return -1;
    }
    return ret;
}

int network_test_fclose(FILE *fp)
{
    bool fail = fail_close(fileno(fp));
    int ret = fclose(fp);

    if (fail && ret == 0) {
        errno = EIO;
        return EOF;
    }
    return ret;
}

size_t g_appendCalls = 0;
size_t g_failAppendAt = 0;

int network_test_buffer_append(Buffer *buf, const char *text, size_t len)
{
    if (++g_appendCalls == g_failAppendAt) {
        return -1;
    }
    return buffer_append(buf, text, len);
}

int network_test_map_append(json_map_string_bool *map, const char *key, bool val)
{
    if (++g_appendCalls == g_failAppendAt) {
        return -1;
    }
    return append_json_map_string_bool(map, key, val);
}
