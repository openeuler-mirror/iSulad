/******************************************************************************
 * Copyright (c) Huawei Technologies Co., Ltd. 2017-2026. All rights reserved.
 * iSulad licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 ******************************************************************************/
#include "service_user.h"

#include <strings.h>
#include "isula_libutils/log.h"
#include "err_msg.h"
#include "image_api.h"
#include "specs_api.h"
#include "utils.h"
#include "utils_verify.h"

static int generate_user_and_groups_conf(const container_t *cont, const oci_runtime_spec *oci_spec,
                                         const char *username, defs_process_user **puser)
{
    int ret = -1;

    if (cont == NULL || cont->common_config == NULL || oci_spec == NULL) {
        ERROR("Failed to find container config");
        return -1;
    }

    *puser = util_common_calloc_s(sizeof(defs_process_user));
    if (*puser == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    /* username may be NULL, we will handle it as UID 0 in im_get_user_conf */
    ret = im_get_user_conf(cont->common_config->image_type, cont->common_config->base_fs, cont->hostconfig, username,
                           oci_spec->linux, *puser);
    if (ret != 0) {
        ERROR("Get user failed with '%s'", username ? username : "");
        free_defs_process_user(*puser);
        *puser = NULL;
    }

    return ret;
}

int service_update_process_user(const container_t *cont, oci_runtime_spec *oci_spec)
{
    defs_process_user *puser = NULL;
    const char *username = NULL;

    if (cont == NULL || cont->common_config == NULL || oci_spec == NULL || oci_spec->process == NULL) {
        ERROR("Invalid container process config");
        return -1;
    }
    if (cont->common_config->config != NULL) {
        username = cont->common_config->config->user;
    }

    if (generate_user_and_groups_conf(cont, oci_spec, username, &puser) != 0) {
        return -1;
    }

    free_defs_process_user(oci_spec->process->user);
    oci_spec->process->user = puser;
    return 0;
}

int service_prepare_exec_user(const container_t *cont, const char *username, oci_runtime_spec **spec,
                              defs_process_user **puser)
{
    if (cont == NULL || cont->common_config == NULL || cont->runtime == NULL || spec == NULL || puser == NULL) {
        ERROR("Invalid exec user parameters");
        return -1;
    }
    *spec = NULL;
    *puser = NULL;
    if (!util_valid_str(username) && cont->common_config->config != NULL) {
        username = cont->common_config->config->user;
    }

    if (!util_valid_str(username)) {
        username = NULL;
    }

    // LCR supplies its own default user. Named users need the saved mappings on all runtimes.
    if (username == NULL && strcasecmp(cont->runtime, "lcr") == 0) {
        return 0;
    }

    *spec = load_oci_config(cont->root_path, cont->common_config->id);
    if (*spec == NULL) {
        ERROR("Failed to load OCI config");
        return -1;
    }
    if ((*spec)->process == NULL && strcasecmp(cont->runtime, "lcr") != 0) {
        isulad_try_set_error_message("Missing process in OCI config");
        return -1;
    }
    if (username == NULL && (*spec)->process != NULL && (*spec)->process->user != NULL) {
        // Transfer the startup identity from this private copy, including explicit groups.
        *puser = (*spec)->process->user;
        (*spec)->process->user = NULL;
        return 0;
    }

    // Older specs can lack process.user. Use the same default UID lookup as start.
    return generate_user_and_groups_conf(cont, *spec, username, puser);
}
