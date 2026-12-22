/******************************************************************************
* Copyright (c) Huawei Technologies Co., Ltd. 2020. All rights reserved.
 * iSulad licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
* Author: lifeng
* Create: 2020-06-15
* Description: provide oci image operator definition
*******************************************************************************/
#include "image_rootfs_handler.h"

#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <isula_libutils/host_config.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isula_libutils/log.h"
#include "err_msg.h"
#include "utils.h"
#include "path.h"
#include "utils_convert.h"
#include "utils_file.h"
#include "utils_pwgr.h"

#define MINUID 0
#define MAXUID (((1LL << 31) - 1))
#define DEFAULT_UID 0

#define UnixPasswdPath "/etc/passwd"
#define UnixGroupPath "/etc/group"

static void uids_gids_range_err_log()
{
    ERROR("uids and gids must be in range 0-%lld", MAXUID);
    isulad_set_error_message("uids and gids must be in range 0-%d", MAXUID);
    return;
}

static bool b_user_found(const char *user, const struct passwd *pwbufp)
{
    int uret = -1;
    long long n_user = 0;
    bool userfound = false;

    if (pwbufp == NULL) {
        return false;
    }

    if (user != NULL) {
        uret = util_safe_llong(user, &n_user);
    }

    if (user == NULL && pwbufp->pw_uid == DEFAULT_UID) {
        userfound = true;
    }
    // Treat numeric usename as valid UID
    if (uret == 0 && (long long)pwbufp->pw_uid == n_user) {
        userfound = true;
    }
    if (uret != 0 && user != NULL && strcmp(user, pwbufp->pw_name) == 0) {
        userfound = true;
    }

    return userfound;
}

static int proc_by_fpasswd(FILE *f_passwd, const char *user, defs_process_user *puser, char **matched_username)
{
    int errval = 0;
    bool userfound = false;
    long long n_user = 0;
    char buf[BUFSIZ] = { 0 };
    struct passwd pw;
    struct passwd *pwbufp = NULL;
    int ret = -1;

    if (f_passwd != NULL) {
#if defined (__ANDROID__) || defined(__MUSL__)
        errval = util_getpwent_r(f_passwd, &pw, buf, sizeof(buf), &pwbufp);
#else
        errval = fgetpwent_r(f_passwd, &pw, buf, sizeof(buf), &pwbufp);
#endif

        while (errval == 0 && pwbufp != NULL) {
            userfound = b_user_found(user, pwbufp);
            // Take the first match as valid user
            if (userfound) {
                // oci spec donot use username spec on linux
                free(puser->username);
                puser->username = NULL;
                puser->uid = pwbufp->pw_uid;
                puser->gid = pwbufp->pw_gid;
                *matched_username = util_strdup_s(pwbufp->pw_name);
                break;
            }
#if defined (__ANDROID__) || defined(__MUSL__)
            errval = util_getpwent_r(f_passwd, &pw, buf, sizeof(buf), &pwbufp);
#else
            errval = fgetpwent_r(f_passwd, &pw, buf, sizeof(buf), &pwbufp);
#endif
        }
    }

    if (errval != 0 && errval != ENOENT) {
        ERROR("Failed to parse passwd file: Insufficient buffer space supplied");
        isulad_set_error_message("Failed to parse passwd file: Insufficient buffer space supplied");
        goto out;
    }
    if (!userfound && user != NULL) {
        int uret = util_safe_llong(user, &n_user);
        // user is not a valid numeric UID
        if (uret != 0) {
            ERROR("Unable to find user '%s'", user);
            isulad_set_error_message("Unable to find user '%s': no matching entries in passwd file", user);
            goto out;
        }
        if (n_user < MINUID || n_user > MAXUID) {
            uids_gids_range_err_log();
            goto out;
        }
        puser->uid = (uid_t)n_user;
    }
    ret = 0;

out:
    memset(buf, 0, sizeof(buf));
    memset(&pw, 0, sizeof(struct passwd));
    return ret;
}

static int append_additional_gids(gid_t gid, gid_t **additional_gids, size_t *len)
{
    int ret = 0;
    size_t new_len = 0;
    size_t i;
    gid_t *new_gids = NULL;

    if (*len > (SIZE_MAX / sizeof(gid_t)) - 1) {
        ERROR("Out of memory");
        return -1;
    }

    new_len = *len + 1;

    for (i = 0; i < *len; i++) {
        if ((*additional_gids)[i] == gid) {
            return 0;
        }
    }

    ret = util_mem_realloc((void **)&new_gids, new_len * sizeof(gid_t), *additional_gids, (*len) * sizeof(gid_t));
    if (ret != 0) {
        ERROR("Out of memory");
        return -1;
    }
    *additional_gids = new_gids;
    (*additional_gids)[*len] = gid;
    *len = new_len;
    return 0;
}

static int search_group_list(struct group *gbufp, const char *username, defs_process_user *puser)
{
    char **username_list = gbufp->gr_mem;
    while (username_list != NULL && *username_list != NULL) {
        if (strcmp(*username_list, username) == 0) {
            if (append_additional_gids(gbufp->gr_gid, &puser->additional_gids, &puser->additional_gids_len)) {
                ERROR("Failed to append additional groups");
                return -1;
            }
            break;
        }
        username_list++;
    }
    return 0;
}

static bool check_group_found(const char *group, const struct group *gbufp)
{
    int gret = -1;
    long long n_grp = 0;

    if (group != NULL) {
        gret = util_safe_llong(group, &n_grp);
    }

    if (gret == 0 && n_grp == (long long)gbufp->gr_gid) {
        return true;
    }
    if (gret != 0 && group != NULL && strcmp(group, gbufp->gr_name) == 0) {
        return true;
    }

    return false;
}

static int read_user_file(const char *basefs, const char *user_path, FILE **stream)
{
    int ret = 0;
    struct stat st;
    char *real_path = NULL;

    if (util_realpath_in_scope(basefs, user_path, &real_path) < 0) {
        ERROR("user target file '%s' real path must be under '%s'", user_path, basefs);
        isulad_set_error_message("user target file '%s' real path must be under '%s'", user_path, basefs);
        ret = -1;
        goto out;
    }

    errno = 0;
    *stream = util_fopen(real_path, "r");
    if (*stream == NULL) {
        int err = errno != 0 ? errno : EIO;
        // Missing account files are valid in minimal images. Keep the legacy passwd fallback.
        if (err != ENOENT && strcmp(user_path, UnixGroupPath) == 0) {
            ERROR("Failed to open %s: %s", user_path, strerror(err));
            isulad_set_error_message("Failed to open %s: %s", user_path, strerror(err));
            ret = -1;
        } else if (err != ENOENT) {
            WARN("Failed to open %s: %s", user_path, strerror(err));
        }
        goto out;
    }

    if (fstat(fileno(*stream), &st) != 0) {
        int err = errno;
        ERROR("Failed to stat %s: %s", user_path, strerror(err));
        isulad_set_error_message("Failed to stat %s: %s", user_path, strerror(err));
        ret = -1;
    } else if (st.st_size > REGULAR_FILE_SIZE) {
        ERROR("File %s is more than %lld", real_path, (long long)REGULAR_FILE_SIZE);
        isulad_set_error_message("File %s is more than %lld", user_path, (long long)REGULAR_FILE_SIZE);
        ret = -1;
    }

out:
    free(real_path);
    return ret;
}

typedef struct {
    const char *basefs;
    bool initialized;
    FILE *stream;
    char *buf;
    size_t len;
} group_reader;

// Resolve the group file only for a requested lookup. Reuse the same stream (or absence)
// when explicit supplementary groups require a second pass.
static int start_group_scan(group_reader *reader)
{
    if (!reader->initialized) {
        if (read_user_file(reader->basefs, UnixGroupPath, &reader->stream) != 0) {
            return -1;
        }
        reader->initialized = true;
    } else if (reader->stream != NULL && fseek(reader->stream, 0, SEEK_SET) != 0) {
        isulad_try_set_error_message("Failed to rewind /etc/group");
        return -1;
    }
    return 0;
}

static int grow_group_buffer(group_reader *reader)
{
    size_t next = reader->len == 0 ? BUFSIZ : reader->len * 2;
    char *buf = NULL;

    // Bound scratch space for both the line and its member pointers by the group file size limit.
    if (reader->len >= REGULAR_FILE_SIZE) {
        isulad_try_set_error_message("Group entry exceeds the %lld byte buffer limit", (long long)REGULAR_FILE_SIZE);
        return -1;
    }
    if (next > REGULAR_FILE_SIZE) {
        next = REGULAR_FILE_SIZE;
    }
    buf = realloc(reader->buf, next);
    if (buf == NULL) {
        isulad_try_set_error_message("Failed to allocate group entry buffer");
        return -1;
    }
    reader->buf = buf;
    reader->len = next;
    return 0;
}

// A NULL entry means EOF or an absent group file.
static int read_group_entry(group_reader *reader, struct group *grp, struct group **entry)
{
    FILE *stream = reader->stream;
    fpos_t pos;
    int rc;

    *entry = NULL;
    if (stream == NULL) {
        return 0;
    }
    if (reader->buf == NULL && grow_group_buffer(reader) != 0) {
        return -1;
    }
    // The Android/musl parser may consume input before reporting ERANGE.
    if (fgetpos(stream, &pos) != 0) {
        isulad_try_set_error_message("Failed to get /etc/group position");
        return -1;
    }
    for (;;) {
#if defined(__ANDROID__) || defined(__MUSL__)
        rc = util_getgrent_r(stream, grp, reader->buf, reader->len, entry);
#else
        rc = fgetgrent_r(stream, grp, reader->buf, reader->len, entry);
#endif
        if (ferror(stream) || (rc != 0 && rc != ENOENT && rc != ERANGE)) {
            isulad_try_set_error_message("Failed to read /etc/group");
            return -1;
        }
        if (rc != ERANGE) {
            if (rc == ENOENT) {
                *entry = NULL;
            }
            return 0;
        }
        if (grow_group_buffer(reader) != 0) {
            return -1;
        }
        if (fsetpos(stream, &pos) != 0) {
            isulad_try_set_error_message("Failed to restore /etc/group position");
            return -1;
        }
    }
}

// Match container-side GID ranges, including non-contiguous mappings.
static bool gid_is_mapped(const oci_runtime_config_linux *config, gid_t gid)
{
    size_t i;

    for (i = 0; i < config->gid_mappings_len; i++) {
        const defs_id_mapping *map = config->gid_mappings[i];
        if (map != NULL && gid >= map->container_id && gid - map->container_id < map->size) {
            return true;
        }
    }
    return false;
}

static int proc_by_fgroup(group_reader *reader, const char *group, defs_process_user *puser,
                          const char *matched_username, const oci_runtime_config_linux *config)
{
    struct group grp;
    struct group *entry = NULL;
    long long n_grp = 0;

    if (group == NULL && (matched_username == NULL || config == NULL)) {
        return 0;
    }

    if (start_group_scan(reader) != 0) {
        return -1;
    }
    while (true) {
        if (read_group_entry(reader, &grp, &entry) != 0) {
            return -1;
        }
        if (entry == NULL) {
            break;
        }
        if (group != NULL) {
            if (check_group_found(group, entry)) {
                puser->gid = entry->gr_gid;
                return 0;
            }
            continue;
        }
        // Only implicit memberships are constrained by the container GID range.
        if (gid_is_mapped(config, entry->gr_gid) && search_group_list(entry, matched_username, puser) != 0) {
            return -1;
        }
    }

    if (group == NULL) {
        return 0;
    }
    if (util_safe_llong(group, &n_grp) != 0) {
        ERROR("Unable to find group '%s'", group);
        isulad_set_error_message("Unable to find group '%s': no matching entries in group file", group);
        return -1;
    }
    if (n_grp < MINUID || n_grp > MAXUID) {
        uids_gids_range_err_log();
        return -1;
    }
    puser->gid = (gid_t)n_grp;
    return 0;
}

static int append_additional_groups(const struct group *grp, struct group **groups, size_t *len)
{
    int ret = 0;
    struct group *new_groups = NULL;
    size_t new_len = *len + 1;

    ret = util_mem_realloc((void **)&new_groups, new_len * sizeof(struct group), *groups,
                           (*len) * sizeof(struct group));
    if (ret != 0) {
        ERROR("Out of memory");
        return -1;
    }
    *groups = new_groups;
    (*groups)[*len].gr_name = util_strdup_s(grp->gr_name);
    (*groups)[*len].gr_gid = grp->gr_gid;
    *len = new_len;
    return 0;
}

static bool group_matched(const char *group, const struct group *gbufp)
{
    bool matched = false;
    long long n_gid = 0;
    int gret = -1;

    if (group == NULL || gbufp == NULL) {
        return false;
    }

    gret = util_safe_llong(group, &n_gid);
    if (strcmp(group, gbufp->gr_name) == 0 || (gret == 0 && n_gid == gbufp->gr_gid)) {
        matched = true;
    }

    return matched;
}

static int get_one_additional_group(const char *additional_group, struct group *groups, size_t groups_len,
                                    defs_process_user *puser)
{
    int ret = 0;
    int gret = -1;
    long long n_gid = 0;
    bool found = false;
    size_t j;

    for (j = 0; groups != NULL && j < groups_len; j++) {
        // Only take the first founded group
        if (group_matched(additional_group, &groups[j])) {
            found = true;
            if (append_additional_gids(groups[j].gr_gid, &puser->additional_gids, &puser->additional_gids_len)) {
                ERROR("Failed to append additional groups");
                ret = -1;
                goto out;
            }
            break;
        }
    }

    if (!found) {
        gret = util_safe_llong(additional_group, &n_gid);
        if (gret != 0) {
            ERROR("Unable to find group %s", additional_group);
            isulad_set_error_message("Unable to find group %s", additional_group);
            ret = -1;
            goto out;
        }
        if (n_gid < MINUID || n_gid > MAXUID) {
            uids_gids_range_err_log();
            ret = -1;
            goto out;
        }
        if (append_additional_gids((gid_t)n_gid, &puser->additional_gids, &puser->additional_gids_len)) {
            ERROR("Failed to append additional groups");
            ret = -1;
            goto out;
        }
    }

out:
    return ret;
}

static int get_additional_groups(char **additional_groups, size_t additional_groups_len, group_reader *reader,
                                 defs_process_user *puser)
{
    int ret = 0;
    size_t i;
    size_t groups_len = 0;
    struct group grp;
    struct group *gbufp = NULL;
    struct group *groups = NULL;

    if (start_group_scan(reader) != 0) {
        return -1;
    }
    while (true) {
        if (read_group_entry(reader, &grp, &gbufp) != 0) {
            ret = -1;
            goto cleanup;
        }
        if (gbufp == NULL) {
            break;
        }
        for (i = 0; i < additional_groups_len; i++) {
            if (!group_matched(additional_groups[i], gbufp)) {
                continue;
            }
            if (append_additional_groups(gbufp, &groups, &groups_len)) {
                ret = -1;
                goto cleanup;
            }
        }
    }

    for (i = 0; i < additional_groups_len; i++) {
        ret = get_one_additional_group(additional_groups[i], groups, groups_len, puser);
        if (ret != 0) {
            ret = -1;
            goto cleanup;
        }
    }

cleanup:
    for (i = 0; groups != NULL && i < groups_len; i++) {
        free(groups[i].gr_name);
    }
    free(groups);

    return ret;
}

static int resolve_basefs(const char *basefs, char **resolved_basefs)
{
    struct stat s;
    char real_path[PATH_MAX + 1] = { 0 };

    if (strlen(basefs) > PATH_MAX || !realpath(basefs, real_path)) {
        ERROR("invalid file path %s", basefs);
        return -1;
    }

    if (stat(real_path, &s) < 0) {
        SYSERROR("stat failed.");
        return -1;
    }

    if ((s.st_mode & S_IFMT) == S_IFDIR) {
        *resolved_basefs = util_strdup_s(real_path);
    } else {
        *resolved_basefs = util_strdup_s("/");
    }

    return 0;
}

static int get_exec_user(const char *username, FILE *f_passwd, group_reader *reader, defs_process_user *puser,
                         const oci_runtime_config_linux *config)
{
    int ret = 0;
    char *tmp = NULL;
    char *user = NULL;
    char *group = NULL;
    char *matched_username = NULL;

    // parse user and group by username
    util_parse_user_group(username, &user, &group, &tmp);

    // proc by f_passwd
    ret = proc_by_fpasswd(f_passwd, user, puser, &matched_username);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    // proc by f_group
    ret = proc_by_fgroup(reader, group, puser, matched_username, config);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

cleanup:
    free(matched_username);
    free(tmp);
    return ret;
}

int get_user_from_image_roofs(const char *basefs, const host_config *hc, const char *userstr,
                              const oci_runtime_config_linux *config, defs_process_user *puser)
{
    int ret = 0;
    FILE *f_passwd = NULL;
    group_reader reader = { 0 };
    char *resolved_basefs = NULL;

    if (basefs == NULL || puser == NULL || hc == NULL) {
        return -1;
    }

    ret = resolve_basefs(basefs, &resolved_basefs);
    if (ret != 0) {
        goto cleanup;
    }

    ret = read_user_file(resolved_basefs, UnixPasswdPath, &f_passwd);
    if (ret != 0) {
        goto cleanup;
    }
    reader.basefs = resolved_basefs;

    // Only inherit memberships covered by the container's saved mapping, never from the host rootfs.
    if (strcmp(resolved_basefs, "/") == 0 || config == NULL || config->uid_mappings == NULL ||
        config->uid_mappings_len == 0 || config->gid_mappings == NULL || config->gid_mappings_len == 0) {
        config = NULL;
    }
    ret = get_exec_user(userstr, f_passwd, &reader, puser, config);
    if (ret != 0) {
        goto cleanup;
    }

    if (hc->group_add != NULL && hc->group_add_len > 0) {
        if (hc->group_add_len > LIST_SIZE_MAX) {
            ERROR("Too many groups to add, the limit is %lld", LIST_SIZE_MAX);
            isulad_set_error_message("Too many groups to add, the limit is %d", LIST_SIZE_MAX);
            ret = -1;
            goto cleanup;
        }
        ret = get_additional_groups(hc->group_add, hc->group_add_len, &reader, puser);
        if (ret != 0) {
            goto cleanup;
        }
    }

    // CVE-2022-36109
    // add primary group to additional groups
    ret = append_additional_gids(puser->gid, &puser->additional_gids, &puser->additional_gids_len);
    if (ret != 0) {
        goto cleanup;
    }

cleanup:
    if (f_passwd != NULL) {
        fclose(f_passwd);
    }
    free(reader.buf);
    if (reader.stream != NULL) {
        fclose(reader.stream);
    }

    free(resolved_basefs);

    return ret;
}
