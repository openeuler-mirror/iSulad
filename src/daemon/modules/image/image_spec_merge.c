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
* Create: 2020-10-10
* Description: provide oci image operator definition
*******************************************************************************/
#include "image_spec_merge.h"

#include "map.h"
#include "utils.h"
#include "isula_libutils/log.h"
#include "err_msg.h"

// The caller has checked the combined count before deduplication.
static int grow_container_env(container_config *container_spec, size_t env_len)
{
    int ret = 0;
    size_t new_size = 0;
    size_t old_size = 0;
    char **temp = NULL;

    new_size = (container_spec->env_len + env_len) * sizeof(char *);
    old_size = container_spec->env_len * sizeof(char *);
    ret = util_mem_realloc((void **)&temp, new_size, container_spec->env, old_size);
    if (ret != 0) {
        ERROR("Failed to realloc memory for envionment variables");
        return -1;
    }

    container_spec->env = temp;
    return 0;
}

// build the reverse index of the image env: key -> first index of the key
// in env. the first occurrence of a duplicated image key is the only
// candidate to be appended, later duplicates are marked as covered, same
// as the first-occurrence-wins behavior of the old scan. returns -1 on
// allocation failure, 0 on success
static int index_image_env(map_t *index, bool *append_mark, const char **env, size_t env_len, size_t *pending)
{
    size_t i = 0;
    char **im_kv = NULL;
    int idx = 0;

    for (i = 0; i < env_len; i++) {
        if (env[i] == NULL) {
            continue;
        }
        im_kv = util_string_split(env[i], '=');
        if (im_kv == NULL) {
            ERROR("Failed to split image env entry at index %zu", i);
            return -1;
        }
        if (map_search(index, im_kv[0]) == NULL) {
            idx = (int)i;
            if (!map_replace(index, im_kv[0], &idx)) {
                ERROR("Failed to index image env entry at index %zu", i);
                util_free_array(im_kv);
                return -1;
            }
            append_mark[i] = true;
            (*pending)++;
        }
        util_free_array(im_kv);
    }
    return 0;
}

// walk the container env and unmark the image keys already defined by the
// container, the container entries keep precedence over the image ones.
// stop as soon as every image key was covered, so the remaining tail of a
// huge container env list is not scanned. returns -1 on allocation
// failure, 0 on success
static int unmark_covered_image_env(map_t *index, bool *append_mark, char **envs, size_t envs_len, size_t *pending)
{
    size_t i = 0;
    char **custom_kv = NULL;

    for (i = 0; i < envs_len; i++) {
        int *idx = NULL;
        if (*pending == 0) {
            break;
        }
        if (envs[i] == NULL) {
            continue;
        }
        custom_kv = util_string_split(envs[i], '=');
        if (custom_kv == NULL) {
            ERROR("Failed to split container env entry at index %zu", i);
            return -1;
        }
        idx = (int *)map_search(index, custom_kv[0]);
        if (idx != NULL && append_mark[*idx]) {
            append_mark[*idx] = false;
            (*pending)--;
        }
        util_free_array(custom_kv);
    }
    return 0;
}

// append the still uncovered image env entries in image original order
static void append_uncovered_image_env(const bool *append_mark, const char **env, size_t env_len,
                                       container_config *container_spec)
{
    size_t i = 0;

    for (i = 0; i < env_len; i++) {
        if (!append_mark[i]) {
            continue;
        }
        container_spec->env[container_spec->env_len] = util_strdup_s(env[i]);
        container_spec->env_len++;
    }
}

int image_spec_merge_env(const char **env, size_t env_len, container_config *container_spec)
{
    int ret = 0;
    map_t *index = NULL;
    bool *append_mark = NULL;
    size_t pending = 0;

    if (env == NULL || env_len == 0 || container_spec == NULL) {
        return 0;
    }

    // Reject oversized input before allocating the index, even if all keys would be covered.
    if (container_spec->env_len > LIST_ENV_SIZE_MAX || env_len > LIST_ENV_SIZE_MAX - container_spec->env_len) {
        ERROR("The length of envionment variables is too long, the limit is %lld", LIST_ENV_SIZE_MAX);
        isulad_set_error_message("The length of envionment variables is too long, the limit is %lld",
                                 LIST_ENV_SIZE_MAX);
        return -1;
    }

    append_mark = util_common_calloc_s(env_len * sizeof(bool));
    if (append_mark == NULL) {
        ERROR("Out of memory");
        return -1;
    }
    index = map_new(MAP_STR_INT, MAP_DEFAULT_CMP_FUNC, MAP_DEFAULT_FREE_FUNC);
    if (index == NULL) {
        ERROR("Out of memory");
        free(append_mark);
        return -1;
    }

    if (index_image_env(index, append_mark, env, env_len, &pending) != 0 ||
        unmark_covered_image_env(index, append_mark, container_spec->env, container_spec->env_len, &pending) != 0) {
        ERROR("Failed to merge image env");
        ret = -1;
        goto out;
    }

    if (pending > 0) {
        if (grow_container_env(container_spec, pending) != 0) {
            ret = -1;
            goto out;
        }
        append_uncovered_image_env(append_mark, env, env_len, container_spec);
    }

out:
    map_free(index);
    free(append_mark);
    return ret;
}
