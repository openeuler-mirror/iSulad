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
* Author: gaohuatao
* Create: 2020-05-14
* Description: isula load operator implement
*******************************************************************************/
#ifndef DAEMON_MODULES_IMAGE_OCI_OCI_LOAD_H
#define DAEMON_MODULES_IMAGE_OCI_OCI_LOAD_H

#include <stddef.h>
#include <sys/types.h>

#include "image_api.h"
#include "isula_libutils/image_manifest_items.h"
#include "isula_libutils/oci_image_manifest.h"
#include "isula_libutils/oci_image_spec.h"
#include "isula_libutils/json_common.h"
#include "utils_timestamp.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    // uncompressed_digest
    char *diff_id;
    // with "sha256:" prefix
    char *chain_id;
    char *fpath;
    // Metadata from preflight. Registration verifies the file again before use.
    dev_t device;
    ino_t inode;
    off_t size;
    // layer already exist in storage
    bool alread_exist;
} load_layer_blob_t;

typedef struct {
    load_layer_blob_t **layers;
    size_t layers_len;
    char **repo_tags;
    size_t repo_tags_len;
    // path of the pinned config descriptor (/proc/self/fd/<config_fd>),
    // valid only while config_fd is open
    char *config_fpath;
    // pinned descriptor of the verified config file, held until load ends
    int config_fd;
    char *im_id;
    char *im_digest;
    char *manifest_fpath;
    char *manifest_digest;
    types_timestamp_t create_time;
    oci_image_manifest *manifest;
    // Borrowed IDs in layers[]. Keep the reused parent held across rollback.
    const char *reused_parent;
    const char *registered_top;
} load_image_t;

int oci_do_load(const im_load_request *request);

#ifdef __cplusplus
}
#endif

#endif
