/******************************************************************************
 * Copyright (c) Huawei Technologies Co., Ltd. 2017-2019. All rights reserved.
 * iSulad licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 * Author: tanyifeng
 * Create: 2017-11-22
 * Description: provide container network callback function definition
 ********************************************************************************/
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "execution_network.h"

#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <isula_libutils/container_config.h>
#include <isula_libutils/json_common.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "isula_libutils/log.h"
#ifdef ENABLE_USERNS_REMAP
#include "isulad_config.h"
#endif
#include "utils.h"
#include "buffer.h"
#include "container_api.h"
#include "namespace.h"
#include "path.h"
#include "constants.h"
#include "err_msg.h"
#include "utils_file.h"
#include "utils_string.h"
#include "network_namespace.h"
#include "utils_network.h"

#define NETWORK_FIELD_DELIMS " \t\r\n"

// A non-NULL write_error permits a read-only fallback for an existing hostname.
// The caller must check the saved error before attempting a write.
static int open_network_file_at(int dirfd, const char *name, int flags, mode_t mode, int *write_error)
{
    const int safe_flags = O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
    int fd = openat(dirfd, name, flags | safe_flags, mode);

    if (write_error != NULL) {
        *write_error = 0;
        if (fd < 0 && (errno == EACCES || errno == EPERM || errno == EROFS)) {
            *write_error = errno;
            fd = openat(dirfd, name, O_RDONLY | safe_flags);
            if (fd < 0) {
                errno = *write_error;
            }
        }
    }
    return fd;
}

// Resolve each component relative to its parent directory without following symlinks below rootfs.
// On success the caller owns the regular file descriptor.
static int open_under_rootfs_nofollow(const char *rootfs, const char *relpath, int flags, mode_t mode,
                                      struct stat *info, int *write_error)
{
    int fd = -1;
    int cur = -1;
    int saved_errno;
    char *copy = NULL;
    char *saveptr = NULL;
    char *token = NULL;
    struct stat st;

    if (rootfs == NULL || relpath == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    cur = open(rootfs, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) {
        goto open_error;
    }
    copy = strdup(relpath);
    if (copy == NULL) {
        goto open_error;
    }

    token = strtok_r(copy, "/", &saveptr);
    for (;;) {
        char *next = NULL;
        int subfd;

        if (token == NULL || strcmp(token, ".") == 0 || strcmp(token, "..") == 0) {
            ERROR("Invalid relative path '%s' under rootfs '%s'", relpath, rootfs);
            isulad_set_error_message("Invalid network file path %s", relpath);
            goto out;
        }
        next = strtok_r(NULL, "/", &saveptr);
        if (next == NULL) {
            break;
        }
        subfd = openat(cur, token, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (subfd < 0) {
            goto open_error;
        }
        close(cur);
        cur = subfd;
        token = next;
    }

    fd = open_network_file_at(cur, token, flags, mode, write_error);
    if (fd < 0) {
        goto open_error;
    }
    if (fstat(fd, &st) != 0) {
        saved_errno = errno;
        SYSERROR("Failed to stat %s", relpath);
        isulad_set_error_message("Failed to stat %s: %s", relpath, strerror(saved_errno));
    } else if (!S_ISREG(st.st_mode)) {
        ERROR("'%s' under rootfs '%s' is not a regular file", relpath, rootfs);
        isulad_set_error_message("%s is not a regular file", relpath);
    } else {
        if (info != NULL) {
            *info = st;
        }
        goto out;
    }
    close(fd);
    fd = -1;
    goto out;

open_error:
    saved_errno = errno;
    SYSERROR("Failed to open '%s' under rootfs '%s'", relpath, rootfs);
    isulad_set_error_message("Failed to open %s: %s", relpath, strerror(saved_errno));
out:
    if (cur >= 0) {
        close(cur);
    }
    free(copy);
    return fd;
}

// rewrite the whole file through an already opened fd, so a path swapped in
// by a symlink race can not redirect the write to another file
static int write_content_to_fd(int fd, const char *filename, const char *content)
{
    size_t len = 0;
    size_t done = 0;
    int saved_errno;

    if (content == NULL || content[0] == '\0') {
        return 0;
    }
    len = strlen(content);
    if (ftruncate(fd, 0) != 0) {
        saved_errno = errno;
        SYSERROR("Failed to truncate %s", filename);
        isulad_set_error_message("Failed to truncate %s: %s", filename, strerror(saved_errno));
        return -1;
    }

    while (done < len) {
        ssize_t nwritten = pwrite(fd, content + done, len - done, (off_t)done);
        if (nwritten < 0 && errno == EINTR) {
            continue;
        }
        if (nwritten <= 0) {
            saved_errno = nwritten == 0 ? EIO : errno;
            ERROR("Failed to write %s: %s", filename, strerror(saved_errno));
            isulad_set_error_message("Failed to write %s: %s", filename, strerror(saved_errno));
            return -1;
        }
        done += (size_t)nwritten;
    }

    return 0;
}

static int report_network_close_error(const char *filename)
{
    int saved_errno = errno;

    SYSERROR("Failed to close %s", filename);
    isulad_try_set_error_message("Failed to close %s: %s", filename, strerror(saved_errno));
    return -1;
}

struct network_file {
    const char *path;
    int fd;
    FILE *stream;
    struct stat info;
    Buffer *content;
    bool modified;
};

static int prepare_hostname(struct network_file *file, const char *rootfs, const char *hostname, bool remap)
{
    int write_error = 0;
    size_t used = 0;
    char sbuf[MAX_HOST_NAME_LEN + 1] = { 0 };

    if (hostname == NULL || hostname[0] == '\0') {
        if (!remap) {
            return 0;
        }
        file->fd = open_under_rootfs_nofollow(rootfs, file->path, O_RDONLY, 0, &file->info, NULL);
        return file->fd < 0 ? -1 : 0;
    }

    file->fd = open_under_rootfs_nofollow(rootfs, file->path, O_RDWR | O_CREAT, NETWORK_MOUNT_FILE_MODE,
                                         &file->info, &write_error);
    if (file->fd < 0) {
        return -1;
    }

    // One extra byte distinguishes a complete maximum-length entry from a prefix.
    while (used < sizeof(sbuf)) {
        ssize_t nread = util_read_nointr(file->fd, sbuf + used, sizeof(sbuf) - used);
        if (nread < 0) {
            int saved_errno = errno;
            SYSERROR("Failed to read /etc/hostname under rootfs '%s'", rootfs);
            isulad_set_error_message("Failed to read /etc/hostname: %s", strerror(saved_errno));
            return -1;
        }
        if (nread == 0) {
            break;
        }
        used += (size_t)nread;
    }
    if (used == sizeof(sbuf) || memchr(sbuf, '\0', used) != NULL) {
        return 0;
    }
    util_trim_newline(sbuf);
    (void)util_trim_space(sbuf);
    if (sbuf[0] == '\0' || strcmp("localhost", sbuf) == 0) {
        if (write_error != 0) {
            isulad_set_error_message("Failed to open /etc/hostname for writing: %s", strerror(write_error));
            return -1;
        }
        file->content = buffer_alloc(strlen(hostname) + 1);
        if (file->content == NULL || buffer_append(file->content, hostname, strlen(hostname)) != 0) {
            isulad_try_set_error_message("Failed to prepare %s", file->path);
            return -1;
        }
        file->modified = true;
    }
    return 0;
}

static int fopen_network(struct network_file *file, const char *rootfs)
{
    int fd = -1;
    const char *filename = file->path;

    // Match util_fopen("a+") creation permissions, without O_APPEND for pwrite.
    fd = open_under_rootfs_nofollow(rootfs, filename, O_RDWR | O_CREAT, 0666, &file->info, NULL);
    if (fd < 0) {
        isulad_try_set_error_message("Failed to open '%s' under rootfs '%s'", filename, rootfs);
        return -1;
    }

    if (file->info.st_size > REGULAR_FILE_SIZE) {
        ERROR("Target file '%s', size exceed limit: %lld", filename, REGULAR_FILE_SIZE);
        isulad_set_error_message("Target file '%s', size exceed limit: %lld", filename, REGULAR_FILE_SIZE);
        close(fd);
        return -1;
    }

    file->content = buffer_alloc((size_t)file->info.st_size + 1);
    if (file->content == NULL) {
        isulad_set_error_message("Failed to allocate buffer for %s", filename);
        close(fd);
        return -1;
    }
    // fclose owns the original close-on-exec descriptor after fdopen succeeds.
    file->stream = fdopen(fd, "r+");
    if (file->stream == NULL) {
        int saved_errno = errno;
        SYSERROR("Failed to open %s.", filename);
        isulad_set_error_message("Failed to open %s: %s", filename, strerror(saved_errno));
        close(fd);
        return -1;
    }
    return 0;
}

static int check_network_read(FILE *fp, const char *filename)
{
    int saved_errno = errno;

    if (feof(fp) && !ferror(fp)) {
        return 0;
    }
    if (saved_errno == 0) {
        saved_errno = EIO;
    }
    ERROR("Failed to read %s: %s", filename, strerror(saved_errno));
    isulad_set_error_message("Failed to read %s: %s", filename, strerror(saved_errno));
    return -1;
}

// Retain the file verbatim and index only requested entries. Appending to a growing
// buffer avoids copying the entire file for every input line.
static int append_network_content(struct network_file *file, const char *text)
{
    size_t len = strlen(text);

    if (len > REGULAR_FILE_SIZE - buffer_strlen(file->content)) {
        isulad_set_error_message("Merged file '%s' exceeds the size limit: %lld", file->path, REGULAR_FILE_SIZE);
        return -1;
    }
    return buffer_append(file->content, text, len);
}

static int ensure_network_newline(struct network_file *file)
{
    size_t len = buffer_strlen(file->content);

    if (len != 0 && file->content->contents[len - 1] != '\n') {
        return append_network_content(file, "\n");
    }
    return 0;
}

// The value records whether a requested entry already occurs in the input.
static int request_entry(json_map_string_bool *entries, const char *key)
{
    size_t i;

    if (key == NULL || key[0] == '\0') {
        return -1;
    }
    for (i = 0; i < entries->len; i++) {
        if (strcmp(key, entries->keys[i]) == 0) {
            return 0;
        }
    }
    return append_json_map_string_bool(entries, key, false);
}

// Return true only for the first match of a requested entry.
static bool mark_present(json_map_string_bool *entries, const char *key)
{
    size_t i;

    for (i = 0; i < entries->len; i++) {
        if (strcmp(key, entries->keys[i]) == 0) {
            bool first = !entries->values[i];
            entries->values[i] = true;
            return first;
        }
    }
    return false;
}

static int append_missing_lines(struct network_file *file, const json_map_string_bool *entries, const char *prefix)
{
    size_t i;

    for (i = 0; i < entries->len; i++) {
        if (entries->values[i]) {
            continue;
        }
        if (ensure_network_newline(file) != 0 || append_network_content(file, prefix) != 0 ||
            append_network_content(file, entries->keys[i]) != 0 || append_network_content(file, "\n") != 0) {
            return -1;
        }
        file->modified = true;
    }
    return 0;
}

static int request_hosts(const host_config *host_spec, json_map_string_bool *entries)
{
    size_t i;

    for (i = 0; i < host_spec->extra_hosts_len; i++) {
        const char *host = host_spec->extra_hosts[i];
        const char *sep = host == NULL ? NULL : strchr(host, ':');
        char key[MAX_BUFFER_SIZE];
        int nret;

        if (sep == NULL || sep == host || sep[1] == '\0' || (size_t)(sep - host) >= sizeof(key)) {
            ERROR("Invalid extra host at index %zu", i);
            return -1;
        }
        nret = snprintf(key, sizeof(key), "%s %.*s", sep + 1, (int)(sep - host), host);
        if (nret < 0 || (size_t)nret >= sizeof(key) || request_entry(entries, key) != 0) {
            return -1;
        }
    }
    return 0;
}

static void check_host_aliases(char *line, json_map_string_bool *entries)
{
    char *saveptr = NULL;
    char *ip = NULL;
    char *name = NULL;

    line[strcspn(line, "#")] = '\0';
    ip = strtok_r(line, NETWORK_FIELD_DELIMS, &saveptr);
    if (ip == NULL) {
        return;
    }
    while ((name = strtok_r(NULL, NETWORK_FIELD_DELIMS, &saveptr)) != NULL) {
        char key[MAX_BUFFER_SIZE];
        int nret = snprintf(key, sizeof(key), "%s %s", ip, name);

        if (nret >= 0 && (size_t)nret < sizeof(key)) {
            mark_present(entries, key);
        }
    }
}

static int prepare_hosts(const host_config *host_spec, struct network_file *file)
{
    int ret = -1;
    size_t length = 0;
    char *line = NULL;
    ssize_t nread;
    json_map_string_bool *entries = util_common_calloc_s(sizeof(json_map_string_bool));

    if (entries == NULL || request_hosts(host_spec, entries) != 0) {
        goto out;
    }
    while ((nread = getline(&line, &length, file->stream)) != -1) {
        if (memchr(line, '\0', (size_t)nread) != NULL || append_network_content(file, line) != 0) {
            goto out;
        }
        if (entries->len != 0) {
            check_host_aliases(line, entries);
        }
    }
    if (check_network_read(file->stream, file->path) != 0) {
        goto out;
    }
    ret = append_missing_lines(file, entries, "");
out:
    if (ret != 0) {
        isulad_try_set_error_message("Failed to prepare %s", file->path);
    }
    free(line);
    free_json_map_string_bool(entries);
    return ret;
}

struct dns_list {
    const char *directive;
    json_map_string_bool *entries;
    size_t insert_at;
    bool separate_comment;
};

static json_map_string_bool *request_dns_entries(char **values, size_t len)
{
    size_t i;
    json_map_string_bool *entries = util_common_calloc_s(sizeof(json_map_string_bool));

    if (entries == NULL) {
        return NULL;
    }
    for (i = 0; i < len; i++) {
        if (request_entry(entries, values[i]) != 0) {
            free_json_map_string_bool(entries);
            return NULL;
        }
    }
    return entries;
}

// Only the last search/domain directive takes effect. Options can span multiple lines.
static void check_dns_line(char *line, size_t offset, json_map_string_bool *dns,
                           struct dns_list *search, struct dns_list *options)
{
    char *saveptr = NULL;
    char *token = NULL;
    struct dns_list *list = NULL;
    size_t end = strcspn(line, "#;");
    char *comment = line + end;
    bool has_comment = *comment != '\0';
    bool last_matched = false;

    while (end > 0 && strchr(NETWORK_FIELD_DELIMS, line[end - 1]) != NULL) {
        end--;
    }
    // glibc ignores indented or empty directives, but "search #..." still overrides a previous search.
    token = strtok_r(line, " \t", &saveptr);
    if (token == NULL || token != line || (*comment == '\0' && end <= strlen(token))) {
        return;
    }
    if (strcmp(token, "nameserver") == 0) {
        // An adjacent '#' or ';' is part of the address token.
        token = strtok_r(NULL, " \t\n", &saveptr);
        if (token != NULL) {
            mark_present(dns, token);
        }
        return;
    }
    if (strcmp(token, "search") == 0 || strcmp(token, "domain") == 0) {
        size_t i;
        for (i = 0; i < search->entries->len; i++) {
            search->entries->values[i] = false;
        }
        if (strcmp(token, "domain") == 0) {
            search->insert_at = 0;
            search->separate_comment = false;
            return;
        }
        list = search;
    } else if (strcmp(token, "options") == 0) {
        list = options;
    } else {
        return;
    }
    list->insert_at = offset + end;
    *comment = '\0';
    while ((token = strtok_r(NULL, NETWORK_FIELD_DELIMS, &saveptr)) != NULL) {
        last_matched = mark_present(list->entries, token);
    }
    // A requested domain touching a comment needs a separator even if no domains need appending.
    list->separate_comment = list == search && last_matched && has_comment && line + end == comment;
}

static int append_dns_suffix(struct network_file *file, const char *suffix)
{
    if (suffix == NULL) {
        return ensure_network_newline(file);
    }
    if ((suffix[0] == '#' || suffix[0] == ';') && append_network_content(file, " ") != 0) {
        return -1;
    }
    // Only a CR directly after the new field would become part of its value.
    if (suffix[0] == '\r' && suffix[1] == '\n') {
        suffix++;
    }
    if (append_network_content(file, suffix) != 0) {
        return -1;
    }
    return strchr(suffix, '\n') == NULL ? ensure_network_newline(file) : 0;
}

static int merge_dns_list(struct network_file *file, const struct dns_list *list)
{
    size_t i;
    int ret = -1;
    char *suffix = NULL;
    Buffer *content = file->content;

    for (i = 0; i < list->entries->len && list->entries->values[i]; i++) {
    }
    if (i == list->entries->len && !list->separate_comment) {
        return 0;
    }
    if (list->insert_at != 0) {
        suffix = strdup(content->contents + list->insert_at);
        if (suffix == NULL) {
            return -1;
        }
        content->contents[list->insert_at] = '\0';
        content->bytes_used = list->insert_at;
    } else if (ensure_network_newline(file) != 0 || append_network_content(file, list->directive) != 0) {
        return -1;
    }
    for (; i < list->entries->len; i++) {
        if (list->entries->values[i]) {
            continue;
        }
        if (append_network_content(file, " ") != 0 || append_network_content(file, list->entries->keys[i]) != 0) {
            goto out;
        }
    }
    ret = append_dns_suffix(file, suffix);
    if (ret == 0) {
        file->modified = true;
    }
out:
    free(suffix);
    return ret;
}

static int prepare_resolv(const host_config *host_spec, struct network_file *file)
{
    int ret = -1;
    size_t length = 0;
    char *line = NULL;
    ssize_t nread;
    json_map_string_bool *dns = request_dns_entries(host_spec->dns, host_spec->dns_len);
    struct dns_list search = { .directive = "search" };
    struct dns_list options = { .directive = "options" };

    if (dns == NULL) {
        goto out;
    }
    search.entries = request_dns_entries(host_spec->dns_search, host_spec->dns_search_len);
    if (search.entries == NULL) {
        goto out;
    }
    options.entries = request_dns_entries(host_spec->dns_options, host_spec->dns_options_len);
    if (options.entries == NULL) {
        goto out;
    }
    while ((nread = getline(&line, &length, file->stream)) != -1) {
        size_t offset = buffer_strlen(file->content);

        if (memchr(line, '\0', (size_t)nread) != NULL || append_network_content(file, line) != 0) {
            goto out;
        }
        check_dns_line(line, offset, dns, &search, &options);
    }
    if (check_network_read(file->stream, file->path) != 0 || append_missing_lines(file, dns, "nameserver ") != 0) {
        goto out;
    }
    // Apply the later insertion first so both offsets refer to the original input.
    if (options.insert_at > search.insert_at) {
        if (merge_dns_list(file, &options) != 0 || merge_dns_list(file, &search) != 0) {
            goto out;
        }
    } else if (merge_dns_list(file, &search) != 0 || merge_dns_list(file, &options) != 0) {
        goto out;
    }
    ret = 0;
out:
    if (ret != 0) {
        isulad_try_set_error_message("Failed to prepare %s", file->path);
    }
    free(line);
    free_json_map_string_bool(dns);
    free_json_map_string_bool(search.entries);
    free_json_map_string_bool(options.entries);
    return ret;
}

struct network_owner {
    unsigned int uid;
    unsigned int gid;
};

static int update_network_file(struct network_file *file, const struct network_owner *owner)
{
    int fd = file->stream != NULL ? fileno(file->stream) : file->fd;

    if (file->modified && write_content_to_fd(fd, file->path, file->content->contents) != 0) {
        return -1;
    }
    if (owner != NULL && fchown(fd, owner->uid, owner->gid) != 0) {
        SYSERROR("Failed to chown network file '%s' to %u:%u.", file->path, owner->uid, owner->gid);
        isulad_set_error_message("Failed to chown network file '%s' to %u:%u.", file->path, owner->uid, owner->gid);
        return -1;
    }
    return 0;
}

// A preparation or update failure leaves the remaining files untouched. Always release their descriptors.
static int finish_network_file(struct network_file *file, const struct network_owner *owner, int ret)
{
    int close_ret = 0;

    if (ret == 0 && (file->stream != NULL || file->fd >= 0)) {
        ret = update_network_file(file, owner);
    }
    buffer_free(file->content);
    if (file->stream != NULL) {
        close_ret = fclose(file->stream);
    } else if (file->fd >= 0) {
        close_ret = close(file->fd);
    }
    if (close_ret != 0 && ret == 0) {
        return report_network_close_error(file->path);
    }
    return ret;
}

static bool same_network_file(const struct network_file *a, const struct network_file *b)
{
    return (a->fd >= 0 || a->stream != NULL) && (b->fd >= 0 || b->stream != NULL) &&
           a->info.st_dev == b->info.st_dev && a->info.st_ino == b->info.st_ino;
}

static int finish_network_files(struct network_file *name, struct network_file *hosts, struct network_file *resolv,
                                const char *remap, int ret)
{
    struct network_owner owner = { 0 };
    const struct network_owner *target = remap == NULL ? NULL : &owner;
    unsigned int size = 0;

    // Separate prepared contents cannot be written back to the same inode.
    if (ret == 0 && (same_network_file(hosts, resolv) || same_network_file(name, hosts) ||
                     same_network_file(name, resolv))) {
        isulad_set_error_message("Network files %s, %s and %s must refer to distinct files",
                                 name->path, hosts->path, resolv->path);
        ret = -1;
    }
    if (ret == 0 && remap != NULL && util_parse_user_remap(remap, &owner.uid, &owner.gid, &size) != 0) {
        isulad_set_error_message("Failed to parse user remap for network files");
        ret = -1;
    }
    ret = finish_network_file(name, target, ret);
    ret = finish_network_file(hosts, target, ret);
    return finish_network_file(resolv, target, ret);
}

static int merge_network_for_universal_container(const host_config *host_spec, const char *runtime_root, const char *id)
{
    int ret = 0;
    int nret = 0;
    char root_path[PATH_MAX] = { 0x00 };
    struct network_file name = { .path = "/hostname", .fd = -1 };
    struct network_file hosts = { .path = "/hosts", .fd = -1 };
    struct network_file resolv = { .path = "/resolv.conf", .fd = -1 };
    char *userns_remap = NULL;
#ifdef ENABLE_USERNS_REMAP
    userns_remap = conf_get_isulad_userns_remap();
#endif

    if (runtime_root == NULL || id == NULL) {
        ERROR("empty runtime root or id");
        ret = -1;
        goto out;
    }

    nret = snprintf(root_path, PATH_MAX, "%s/%s", runtime_root, id);
    if (nret < 0 || (size_t)nret >= PATH_MAX) {
        ERROR("Failed to print string");
        ret = -1;
        goto out;
    }

#ifdef ENABLE_USERNS_REMAP
    if (userns_remap != NULL) {
        name.fd = open_under_rootfs_nofollow(root_path, name.path, O_RDONLY, 0, &name.info, NULL);
        if (name.fd < 0) {
            ret = -1;
            goto out;
        }
        hosts.fd = open_under_rootfs_nofollow(root_path, hosts.path, O_RDONLY, 0, &hosts.info, NULL);
        if (hosts.fd < 0) {
            ret = -1;
            goto out;
        }
    }
#endif

    ret = fopen_network(&resolv, root_path);
    if (ret == 0) {
        ret = prepare_resolv(host_spec, &resolv);
    }

out:
    ret = finish_network_files(&name, &hosts, &resolv, userns_remap, ret);
    free(userns_remap);
    return ret;
}

static int check_readonly_fs_for_etc(const char *rootfs, bool *ro)
{
    char *path = NULL;

    if (util_realpath_in_scope(rootfs, "/etc", &path) < 0) {
        SYSERROR("Failed to get real path '/etc' under rootfs '%s'", rootfs);
        isulad_set_error_message("Failed to get real path '/etc' under rootfs '%s'", rootfs);
        return -1;
    }

    *ro = util_check_readonly_fs(path);

    free(path);
    return 0;
}

// modify network file in rootfs
// make sure network file saved if rootfs migrate to another host
static int merge_network_for_syscontainer(const host_config *host_spec, const char *rootfs, const char *hostname)
{
    int ret = -1;
    bool ro = false;
    struct network_file name = { .path = "/etc/hostname", .fd = -1 };
    struct network_file hosts = { .path = "/etc/hosts", .fd = -1 };
    struct network_file resolv = { .path = "/etc/resolv.conf", .fd = -1 };
    const char *remap = host_spec->user_remap;

    if (check_readonly_fs_for_etc(rootfs, &ro) != 0) {
        ERROR("Failed to check network path");
        return -1;
    }

    if (ro) {
        WARN("Readonly filesystem for etc under %s. Skip merge network for syscontainer", rootfs);
        return 0;
    }

    // Keep the validated files open. O_CREAT may leave empty files, but no existing content
    // or owner is changed until all three inputs have been read and merged successfully.
    if (prepare_hostname(&name, rootfs, hostname, remap != NULL) != 0 ||
        fopen_network(&hosts, rootfs) != 0 || fopen_network(&resolv, rootfs) != 0) {
        goto out;
    }
    if (prepare_hosts(host_spec, &hosts) != 0 || prepare_resolv(host_spec, &resolv) != 0) {
        goto out;
    }
    ret = 0;

out:
    return finish_network_files(&name, &hosts, &resolv, remap, ret);
}

int merge_network(const host_config *host_spec, const char *rootfs, const char *runtime_root, const char *id,
                  const char *hostname)
{
    int ret = 0;

    if (host_spec == NULL) {
        return -1;
    }

    if (!host_spec->system_container || rootfs == NULL) {
        ret = merge_network_for_universal_container(host_spec, runtime_root, id);
    } else {
        ret = merge_network_for_syscontainer(host_spec, rootfs, hostname);
    }

    return ret;
}

static container_t *get_networked_container(const char *id, const char *connected_id, bool check_state)
{
    container_t *nc = NULL;

    nc = containers_store_get(connected_id);
    if (nc == NULL) {
        ERROR("No such container: %s", connected_id);
        isulad_set_error_message("No such container: %s", connected_id);
        return NULL;
    }
    if (strcmp(id, nc->common_config->id) == 0) {
        ERROR("cannot join own network");
        isulad_set_error_message("cannot join own network");
        goto cleanup;
    }
    if (!check_state) {
        return nc;
    }
    if (!container_is_running(nc->state)) {
        ERROR("cannot join network of a non running container: %s", connected_id);
        isulad_set_error_message("cannot join network of a non running container: %s", connected_id);
        goto cleanup;
    }
    if (container_is_restarting(nc->state)) {
        ERROR("Container %s is restarting, wait until the container is running", connected_id);
        isulad_set_error_message("Container %s is restarting, wait until the container is running", connected_id);
        goto cleanup;
    }

    return nc;

cleanup:
    container_unref(nc);
    return NULL;
}

static int init_container_network_confs_container(const char *id, const host_config *hc,
                                                  container_config_v2_common_config *v2_spec)
{
    int ret = 0;
    size_t len = strlen(SHARE_NAMESPACE_PREFIX);
    container_t *nc = NULL;

    nc = get_networked_container(id, hc->network_mode + len, false);
    if (nc == NULL) {
        ERROR("Error to get networked container");
        return -1;
    }

    if (nc->common_config->hostname_path != NULL) {
        free(v2_spec->hostname_path);
        v2_spec->hostname_path = util_strdup_s(nc->common_config->hostname_path);
    }
    if (nc->common_config->hosts_path != NULL) {
        free(v2_spec->hosts_path);
        v2_spec->hosts_path = util_strdup_s(nc->common_config->hosts_path);
    }
    if (nc->common_config->resolv_conf_path != NULL) {
        free(v2_spec->resolv_conf_path);
        v2_spec->resolv_conf_path = util_strdup_s(nc->common_config->resolv_conf_path);
    }

    if (nc->common_config->config != NULL && nc->common_config->config->hostname != NULL) {
        free(v2_spec->config->hostname);
        v2_spec->config->hostname = util_strdup_s(nc->common_config->config->hostname);
    }

    container_unref(nc);
    return ret;
}

static int create_default_hostname(const char *id, const char *rootpath, bool share_host,
                                   container_config_v2_common_config *v2_spec)
{
    int ret = 0;
    int nret = 0;
    char file_path[PATH_MAX] = { 0x0 };
    // 2 is '\0' + '\n'
    char hostname_content[MAX_HOST_NAME_LEN + 2] = { 0 };

    if (v2_spec->config->hostname == NULL) {
        char hostname[MAX_HOST_NAME_LEN] = { 0x00 };
        if (share_host) {
            ret = gethostname(hostname, sizeof(hostname));
        } else {
            // max length of hostname from ID is 12 + '\0'
            // the purpose is to truncate the first 12 bits of id,
            // nret is 64, no need to judge
            nret = snprintf(hostname, 13, "%s", id);
            ret = nret < 0 ? 1 : 0;
        }
        if (ret != 0) {
            ERROR("Create hostname error");
            goto out;
        }
        v2_spec->config->hostname = util_strdup_s(hostname);
    }

    nret = snprintf(file_path, PATH_MAX, "%s/%s/%s", rootpath, id, "hostname");
    if (nret < 0 || (size_t)nret >= PATH_MAX) {
        ERROR("Failed to print string");
        ret = -1;
        goto out;
    }

    // 2 is '\0' + '\n'
    nret = snprintf(hostname_content, MAX_HOST_NAME_LEN + 2, "%s\n", v2_spec->config->hostname);
    if (nret < 0 || (size_t)nret >= sizeof(hostname_content)) {
        ERROR("Failed to print string");
        ret = -1;
        goto out;
    }

    if (util_write_file(file_path, hostname_content, strlen(hostname_content), NETWORK_MOUNT_FILE_MODE) != 0) {
        ERROR("Failed to create default hostname");
        ret = -1;
        goto out;
    }

    free(v2_spec->hostname_path);
    v2_spec->hostname_path = util_strdup_s(file_path);

out:
    return ret;
}

static int write_default_hosts(const char *file_path, const char *hostname)
{
    int ret = 0;
    char *content = NULL;
    size_t content_len = 0;
    const char *default_config = "127.0.0.1       localhost\n"
                                 "::1     localhost ip6-localhost ip6-loopback\n"
                                 "fe00::0 ip6-localnet\n"
                                 "ff00::0 ip6-mcastprefix\n"
                                 "ff02::1 ip6-allnodes\n"
                                 "ff02::2 ip6-allrouters\n";
    const char *loop_ip = "127.0.0.1    ";

    if (strlen(hostname) > (((SIZE_MAX - strlen(default_config)) - strlen(loop_ip)) - 2)) {
        ret = -1;
        goto out_free;
    }

    content_len = strlen(default_config) + strlen(loop_ip) + strlen(hostname) + 1 + 1;
    content = util_common_calloc_s(content_len);
    if (content == NULL) {
        ERROR("Memory out");
        ret = -1;
        goto out_free;
    }

    ret = snprintf(content, content_len, "%s%s%s\n", default_config, loop_ip, hostname);
    if (ret < 0 || (size_t)ret >= content_len) {
        ERROR("Failed to generate default hosts");
        ret = -1;
        goto out_free;
    }

    ret = util_write_file(file_path, content, strlen(content), NETWORK_MOUNT_FILE_MODE);
    if (ret != 0) {
        ret = -1;
        goto out_free;
    }

out_free:
    free(content);
    return ret;
}

static int create_default_hosts(const char *id, const char *rootpath, bool share_host,
                                container_config_v2_common_config *v2_spec)
{
    int ret = 0;
    char file_path[PATH_MAX] = { 0x0 };

    ret = snprintf(file_path, PATH_MAX, "%s/%s/%s", rootpath, id, "hosts");
    if (ret < 0 || (size_t)ret >= PATH_MAX) {
        ERROR("Failed to print string");
        ret = -1;
        goto out;
    }

    if (share_host && util_file_exists(ETC_HOSTS)) {
        ret = util_copy_file(ETC_HOSTS, file_path, NETWORK_MOUNT_FILE_MODE);
    } else {
        ret = write_default_hosts(file_path, v2_spec->config->hostname);
    }

    if (ret != 0) {
        ERROR("Failed to create default hosts");
        goto out;
    }

    free(v2_spec->hosts_path);
    v2_spec->hosts_path = util_strdup_s(file_path);

out:
    return ret;
}

static int write_default_resolve(const char *file_path)
{
    const char *default_ipv4_dns = "\nnameserver 8.8.8.8\nnameserver 8.8.4.4\n";

    return util_write_file(file_path, default_ipv4_dns, strlen(default_ipv4_dns), NETWORK_MOUNT_FILE_MODE);
}

static int create_default_resolv(const char *id, const char *rootpath, container_config_v2_common_config *v2_spec)
{
    int ret = 0;
    char file_path[PATH_MAX] = { 0x0 };

    ret = snprintf(file_path, PATH_MAX, "%s/%s/%s", rootpath, id, "resolv.conf");
    if (ret < 0 || (size_t)ret >= PATH_MAX) {
        ERROR("Failed to print string");
        ret = -1;
        goto out;
    }

    if (util_file_exists(RESOLV_CONF_PATH)) {
        ret = util_copy_file(RESOLV_CONF_PATH, file_path, NETWORK_MOUNT_FILE_MODE);
    } else {
        ret = write_default_resolve(file_path);
    }

    if (ret != 0) {
        ERROR("Failed to create default resolv.conf");
        goto out;
    }

    free(v2_spec->resolv_conf_path);
    v2_spec->resolv_conf_path = util_strdup_s(file_path);

out:
    return ret;
}

#ifdef ENABLE_CRI_API_V1
static int init_container_network_confs_sandbox(const char *id, const char *rootpath,
                                                container_config_v2_common_config *v2_spec)
{
    const container_sandbox_info *sandbox_info = v2_spec->sandbox_info;

    if (sandbox_info->hostname != NULL && sandbox_info->hostname_path != NULL) {
        free(v2_spec->config->hostname);
        v2_spec->config->hostname = util_strdup_s(sandbox_info->hostname);
        free(v2_spec->hostname_path);
        v2_spec->hostname_path = util_strdup_s(sandbox_info->hostname_path);
    } else {
        if (create_default_hostname(id, rootpath, false, v2_spec) != 0) {
            ERROR("Failed to create default hostname");
            return -1;
        }
    }

    if (sandbox_info->hosts_path != NULL) {
        free(v2_spec->hosts_path);
        v2_spec->hosts_path = util_strdup_s(sandbox_info->hosts_path);
    } else {
        if (create_default_hosts(id, rootpath, false, v2_spec) != 0) {
            ERROR("Failed to create default hosts");
            return -1;
        }
    }

    if (sandbox_info->resolv_conf_path != NULL) {
        free(v2_spec->resolv_conf_path);
        v2_spec->resolv_conf_path = util_strdup_s(sandbox_info->resolv_conf_path);
    } else {
        if (create_default_resolv(id, rootpath, v2_spec) != 0) {
            ERROR("Failed to create default resolv.conf");
            return -1;
        }
    }

    return 0;
}
#endif

int init_container_network_confs(const char *id, const char *rootpath, const host_config *hc,
                                 container_config_v2_common_config *v2_spec)
{
    int ret = 0;
    bool share_host = namespace_is_host(hc->network_mode);

#ifdef ENABLE_CRI_API_V1
    // If container is sandbox, use sandbox's network config.
    if (namespace_is_sandbox(hc->network_mode, v2_spec->sandbox_info)) {
        return init_container_network_confs_sandbox(id, rootpath, v2_spec);
    }
#endif

    // is container mode
    if (namespace_is_container(hc->network_mode)) {
        return init_container_network_confs_container(id, hc, v2_spec);
    }

    if (create_default_hostname(id, rootpath, share_host, v2_spec) != 0) {
        ERROR("Failed to create default hostname");
        ret = -1;
        goto out;
    }

    if (create_default_hosts(id, rootpath, share_host, v2_spec) != 0) {
        ERROR("Failed to create default hosts");
        ret = -1;
        goto out;
    }

    if (create_default_resolv(id, rootpath, v2_spec) != 0) {
        ERROR("Failed to create default resolv.conf");
        ret = -1;
        goto out;
    }

out:
    return ret;
}

#ifdef ENABLE_NATIVE_NETWORK
static bool verify_bridge_config(const char **bridges, const size_t len)
{
    size_t i = 0;

    if (bridges == NULL || len == 0) {
        ERROR("network is null for bridge network mode");
        return false;
    }

    if (len > MAX_NETWORK_CONFIG_FILE_COUNT) {
        ERROR("config too many bridge");
        isulad_set_error_message("config too many bridge");
        return false;
    }

    for (i = 0; i < len; i++) {
        if (!util_validate_network_name(bridges[i])) {
            ERROR("Invalid network name %s", bridges[i]);
            isulad_set_error_message("Invalid network name %s", bridges[i]);
            return false;
        }
    }

    return true;
}

static int generate_network_element(const char **bridges, const size_t len, defs_map_string_object_networks *networks)
{
#define INTERFACE_NAME_LEN 50
    int i = 0;
    int nret = 0;
    char interface[INTERFACE_NAME_LEN] = { 0 };
    const char *fmt = "eth%d";

    networks->keys = (char **)util_smart_calloc_s(sizeof(char *), len);
    if (networks->keys == NULL) {
        ERROR("Out of memory ");
        return -1;
    }

    networks->values = (defs_map_string_object_networks_element **)util_smart_calloc_s(sizeof(
                                                                                           defs_map_string_object_networks_element *), len);
    if (networks->values == NULL) {
        ERROR("Out of memory ");
        free(networks->keys);
        networks->keys = NULL;
        return -1;
    }

    for (i = 0; i < len; i++) {
        nret = snprintf(interface, sizeof(interface), fmt, i);
        if ((size_t)nret >= sizeof(interface) || nret < 0) {
            ERROR("snprintf interface failed");
            return -1;
        }

        networks->values[i] = (defs_map_string_object_networks_element *)util_common_calloc_s(sizeof(
                                                                                                  defs_map_string_object_networks_element));
        if (networks->values[i] == NULL) {
            ERROR("Out of memory");
            return -1;
        }

        networks->keys[i] = util_strdup_s(bridges[i]);
        networks->values[i]->if_name = util_strdup_s(interface);
        networks->len++;
    }

    return 0;
}
#endif

container_network_settings *generate_network_settings(const host_config *host_config)
{
    container_network_settings *settings = NULL;

    if (host_config == NULL) {
        ERROR("Invalid input");
        return NULL;
    }

    settings = (container_network_settings *)util_common_calloc_s(sizeof(container_network_settings));
    if (settings == NULL) {
        ERROR("Out of memory");
        return NULL;
    }

#ifdef ENABLE_NATIVE_NETWORK
    if (util_native_network_checker(host_config->network_mode)) {
        if (!verify_bridge_config((const char **)host_config->bridge_network, host_config->bridge_network_len)) {
            ERROR("Invalid bridge config");
            goto err_out;
        }

        settings->activation = false;
        settings->networks = (defs_map_string_object_networks *)util_common_calloc_s(sizeof(defs_map_string_object_networks));
        if (settings->networks == NULL) {
            ERROR("Out of memory");
            goto err_out;
        }

        if (generate_network_element((const char **)host_config->bridge_network, host_config->bridge_network_len,
                                     settings->networks) != 0) {
            ERROR("Failed to prepare bridge network element");
            goto err_out;
        }
    }
#endif

#ifdef ENABLE_NATIVE_NETWORK
    if (!util_native_network_checker(host_config->network_mode) && !namespace_is_cni(host_config->network_mode)) {
#else
    if (!namespace_is_cni(host_config->network_mode)) {
#endif
        return settings;
    }

    settings->sandbox_key = new_sandbox_network_key();
    if (settings->sandbox_key == NULL) {
        ERROR("Failed to generate sandbox key");
        goto err_out;
    }

    if (create_network_namespace_file(settings->sandbox_key) != 0) {
        ERROR("Failed to create network namespace");
        goto err_out;
    }

    return settings;

err_out:
    free_container_network_settings(settings);
    return NULL;
}
