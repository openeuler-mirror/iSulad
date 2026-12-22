/******************************************************************************
 * Copyright (c) Huawei Technologies Co., Ltd. 2017-2022. All rights reserved.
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
 * Description: provide image functions
 ******************************************************************************/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <isula_libutils/container_config.h>
#include <isula_libutils/container_inspect.h>
#include <isula_libutils/defs.h>
#include <isula_libutils/host_config.h>
#include <isula_libutils/imagetool_fs_info.h>
#include <isula_libutils/imagetool_image_status.h>
#include <isula_libutils/imagetool_images_list.h>
#ifdef ENABLE_IMAGE_SEARCH
#include <isula_libutils/image_search_image.h>
#include "constants.h"
#endif
#include <isula_libutils/isulad_daemon_configs.h>
#include <isula_libutils/json_common.h>
#include <stdbool.h>
#include <stdint.h>

#include "image_api.h"
#include "err_msg.h"
#include "isula_libutils/log.h"
#include "utils.h"
#include "ext_image.h"
#include "filters.h"

struct bim_ops {
    int (*init)(const isulad_daemon_configs *args);
    void (*clean_resource)(void);

    /* detect whether image is of this bim type */
    bool (*detect)(const char *image_name);

    /* rootfs ops */
    int (*prepare_rf)(const im_prepare_request *request, char **real_rootfs);
    int (*mount_rf)(const im_mount_request *request);
    int (*umount_rf)(const im_umount_request *request);
    int (*delete_rf)(const im_delete_rootfs_request *request);
    int (*export_rf)(const im_export_request *request);
    char *(*resolve_image_name)(const char *image_name);
    char *(*get_dir_rf)(void);
    int (*delete_broken_rf)(const im_delete_rootfs_request *request);

    /* merge image config ops */
    int (*merge_conf)(const char *img_name, container_config *container_spec);

    /* get user config ops */
    int (*get_user_conf)(const char *basefs, host_config *hc, const char *userstr,
                         const oci_runtime_config_linux *config, defs_process_user *puser);

    /* list images */
    int (*list_ims)(const im_list_request *request, imagetool_images_list **images);

    /* get count of images */
    size_t (*get_image_count)(void);

    /* remove image */
    int (*rm_image)(const im_rmi_request *request);

    /* inspect image */
    int (*inspect_image)(const im_inspect_request *request, char **inpected_json);

    int (*container_fs_usage)(const im_container_fs_usage_request *request, imagetool_fs_info **fs_usage);

    int (*image_status)(im_status_request *request, im_status_response *response);

    int (*get_filesystem_info)(im_fs_info_response **response);

    /* import */
    int (*import)(const im_import_request *request, char **id);

    /* load image */
    int (*load_image)(const im_load_request *request);

    /* pull image */
    int (*pull_image)(const im_pull_request *request, stream_func_wrapper *stream, im_pull_response *response);

    /* login */
    int (*login)(const im_login_request *request);

    /* logout */
    int (*logout)(const im_logout_request *request);

    /* Add a tag to the image */
    int (*tag_image)(const im_tag_request *request);

    /* Get summary of the image */
    int (*image_summary)(im_summary_request *request, im_summary_response *response);
#ifdef ENABLE_IMAGE_SEARCH
    int (*search_image)(const im_search_request *request, imagetool_search_result **results);
#endif
};

struct bim {
    /* common arguments */
    const struct bim_ops *ops;
    const char *type;

    char *image_name;
    char *ext_config_image;
    char *container_id;
};

struct bim_type {
    const char *image_type;
    const struct bim_ops *ops;
};

#ifdef ENABLE_OCI_IMAGE
#include "driver.h"
#include "storage.h"
#include "oci_image.h"
#endif

#ifdef ENABLE_REMOTE_IMAGE
#include "remote_image.h"
#endif

#ifdef ENABLE_EMBEDDED_IMAGE
#include "embedded_image.h"
#include "db_all.h"

/* embedded */
static const struct bim_ops g_embedded_ops = {
    .init = embedded_init,
    .clean_resource = embedded_exit,
    .detect = embedded_detect,

    .prepare_rf = embedded_prepare_rf,
    .mount_rf = embedded_mount_rf,
    .umount_rf = embedded_umount_rf,
    .delete_rf = embedded_delete_rf,
    .delete_broken_rf = NULL,
    .export_rf = NULL,
    .get_dir_rf = NULL,

    .merge_conf = embedded_merge_conf,
    .get_user_conf = embedded_get_user_conf,

    .list_ims = embedded_list_images,
    .get_image_count = NULL,
    .rm_image = embedded_remove_image,
    .inspect_image = embedded_inspect_image,
    .resolve_image_name = embedded_resolve_image_name,
    .container_fs_usage = embedded_filesystem_usage,
    .get_filesystem_info = NULL,
    .image_status = NULL,
    .load_image = embedded_load_image,
    .pull_image = NULL,

    .login = NULL,
    .logout = NULL,
    .tag_image = NULL,
    .import = NULL,
    .image_summary = NULL,
#ifdef ENABLE_IMAGE_SEARCH
    .search_image = NULL,
#endif
};
#endif

#ifdef ENABLE_OCI_IMAGE
static const struct bim_ops g_oci_ops = {
    .init = oci_init,
    .clean_resource = oci_exit,
    .detect = oci_detect,

    .prepare_rf = oci_prepare_rf,
    .mount_rf = oci_mount_rf,
    .umount_rf = oci_umount_rf,
    .delete_rf = oci_delete_rf,
    .delete_broken_rf = oci_delete_broken_rf,
    .export_rf = oci_export_rf,
    .get_dir_rf = oci_get_dir_rf,

    .merge_conf = oci_merge_conf_rf,
    .get_user_conf = oci_get_user_conf,

    .list_ims = oci_list_images,
    .get_image_count = oci_get_images_count,
    .rm_image = oci_rmi,
    .inspect_image = oci_inspect_image,
    .resolve_image_name = oci_resolve_image_name,
    .container_fs_usage = oci_container_filesystem_usage,
    .get_filesystem_info = oci_get_filesystem_info,
    .image_status = oci_status_image,
    .load_image = oci_load_image,
    .pull_image = oci_pull_rf,
    .login = oci_login,
    .logout = oci_logout,
    .tag_image = oci_tag,
    .import = oci_import,
    .image_summary = oci_summary_image,
#ifdef ENABLE_IMAGE_SEARCH
    .search_image = oci_search,
#endif
};
#endif

/* external */
static const struct bim_ops g_ext_ops = {
    .init = ext_init,
    .clean_resource = NULL,
    .detect = ext_detect,

    .prepare_rf = ext_prepare_rf,
    .mount_rf = ext_mount_rf,
    .umount_rf = ext_umount_rf,
    .delete_rf = ext_delete_rf,
    .delete_broken_rf = NULL,
    .export_rf = NULL,
    .get_dir_rf = NULL,

    .merge_conf = ext_merge_conf,
    .get_user_conf = ext_get_user_conf,

    .list_ims = ext_list_images,
    .get_image_count = NULL,
    .rm_image = ext_remove_image,
    .inspect_image = ext_inspect_image,
    .resolve_image_name = ext_resolve_image_name,
    .container_fs_usage = ext_filesystem_usage,
    .image_status = NULL,
    .get_filesystem_info = NULL,
    .load_image = ext_load_image,
    .pull_image = NULL,
    .login = ext_login,
    .logout = ext_logout,
    .tag_image = NULL,
    .import = NULL,
    .image_summary = NULL,
#ifdef ENABLE_IMAGE_SEARCH
    .search_image = NULL,
#endif
};

#ifdef ENABLE_REMOTE_IMAGE
/* remote */
static const struct bim_ops g_remote_ops = {
    .init = NULL,
    .clean_resource = NULL,
    .detect = NULL,

    .prepare_rf = remote_prepare_rf,
    .mount_rf = remote_mount_rf,
    .umount_rf = remote_umount_rf,
    .delete_rf = remote_delete_rf,
    .delete_broken_rf = remote_delete_broken_rf,
    .export_rf = NULL,
    .get_dir_rf = NULL,

    .merge_conf = remote_merge_conf_rf,
    .get_user_conf = remote_get_user_conf,

    .list_ims = NULL,
    .get_image_count = NULL,
    .rm_image = remote_rmi,
    .inspect_image = NULL,
    .resolve_image_name = remote_resolve_image_name,
    .container_fs_usage = remote_container_filesystem_usage,
    .get_filesystem_info = remote_get_filesystem_info,
    .image_status = NULL,
    .load_image = NULL,
    .pull_image = NULL,
    .login = NULL,
    .logout = NULL,
    .tag_image = NULL,
    .import = NULL,
    .image_summary = NULL,
#ifdef ENABLE_IMAGE_SEARCH
    .search_image = NULL,
#endif
};
#endif

static const struct bim_type g_bims[] = {
#ifdef ENABLE_OCI_IMAGE
    {
        .image_type = IMAGE_TYPE_OCI,
        .ops = &g_oci_ops,
    },
#endif
    { .image_type = IMAGE_TYPE_EXTERNAL, .ops = &g_ext_ops },
#ifdef ENABLE_EMBEDDED_IMAGE
    { .image_type = IMAGE_TYPE_EMBEDDED, .ops = &g_embedded_ops },
#endif
#ifdef ENABLE_REMOTE_IMAGE
    { .image_type = IMAGE_TYPE_REMOTE, .ops = &g_remote_ops },
#endif
};


static const size_t g_numbims = sizeof(g_bims) / sizeof(struct bim_type);

static const struct bim_type *bim_query(const char *image_name)
{
    size_t i;
    char *temp = NULL;

    for (i = 0; i < g_numbims; i++) {
        if (g_bims[i].ops->resolve_image_name == NULL) {
            WARN("Unimplements resolve image name in %s", g_bims[i].image_type);
            continue;
        }
        if (g_bims[i].ops->detect == NULL) {
            WARN("Unimplements detect in %s", g_bims[i].image_type);
            continue;
        }
        temp = g_bims[i].ops->resolve_image_name(image_name);
        if (temp == NULL) {
            isulad_append_error_message("Failed to resolve image name%s", image_name);
            return NULL;
        }
        int r = g_bims[i].ops->detect(temp);

        free(temp);
        temp = NULL;

        if (r != 0) {
            break;
        }
    }

    if (i == g_numbims) {
        return NULL;
    }
    return &g_bims[i];
}

static const struct bim_type *get_bim_by_type(const char *image_type)
{
    size_t i;

    for (i = 0; i < g_numbims; i++) {
        if (strcmp(g_bims[i].image_type, image_type) == 0) {
            return &g_bims[i];
        }
    }

    ERROR("Backing store %s unknown but not caught earlier\n", image_type);
    return NULL;
}

static void bim_put(struct bim *bim)
{
    if (bim == NULL) {
        return;
    }

    free(bim->image_name);
    bim->image_name = NULL;
    free(bim->ext_config_image);
    bim->ext_config_image = NULL;
    free(bim->container_id);
    bim->container_id = NULL;
    free(bim);
}

static struct bim *bim_get(const char *image_type, const char *image_name, const char *ext_config_image,
                           const char *container_id)
{
    struct bim *bim = NULL;
    const struct bim_type *q = NULL;

    if (image_type == NULL) {
        return NULL;
    }

    q = get_bim_by_type(image_type);
    if (q == NULL) {
        return NULL;
    }

    bim = util_common_calloc_s(sizeof(struct bim));
    if (bim == NULL) {
        return NULL;
    }

    bim->ops = q->ops;
    bim->type = q->image_type;

    if (bim->ops->resolve_image_name == NULL) {
        ERROR("Unimplements resolve image name");
        bim_put(bim);
        return NULL;
    }

    if (image_name != NULL) {
        bim->image_name = bim->ops->resolve_image_name(image_name);
        if (bim->image_name == NULL) {
            isulad_append_error_message("Failed to resolve image name%s", image_name);
            bim_put(bim);
            return NULL;
        }
    }
    if (ext_config_image != NULL) {
        bim->ext_config_image = util_strdup_s(ext_config_image);
    }
    if (container_id != NULL) {
        bim->container_id = util_strdup_s(container_id);
    }
    return bim;
}

int im_resolv_image_name(const char *image_type, const char *image_name, char **resolved_name)
{
    int ret = -1;
    const struct bim_type *q = NULL;

    if (image_type == NULL || image_name == NULL || resolved_name == NULL) {
        ERROR("Image type image_name and resolved_name is required");
        goto out;
    }
    q = get_bim_by_type(image_type);
    if (q == NULL) {
        goto out;
    }
    if (q->ops->resolve_image_name == NULL) {
        ERROR("Get resolve image name umimplements");
        goto out;
    }

    *resolved_name = q->ops->resolve_image_name(image_name);
    if (*resolved_name == NULL) {
        goto out;
    }

    ret = 0;
out:
    return ret;
}

int im_get_filesystem_info(const char *image_type, im_fs_info_response **response)
{
    int ret = -1;
    const struct bim_type *q = NULL;

    if (image_type == NULL || response == NULL) {
        ERROR("Image type and response is required");
        goto out;
    }

    q = get_bim_by_type(image_type);
    if (q == NULL) {
        goto out;
    }
    if (q->ops->get_filesystem_info == NULL) {
        ERROR("Get filesystem info umimplements");
        goto out;
    }

    INFO("Event: {Object: get image filesystem info, Type: inspecting}");
    ret = q->ops->get_filesystem_info(response);
    if (ret != 0) {
        if (*response != NULL && (*response)->errmsg != NULL) {
            ERROR("Get filesystem info failed: %s", (*response)->errmsg);
        } else {
            ERROR("Get filesystem info failed");
        }
        goto out;
    }
    INFO("Event: {Object: get image filesystem info, Type: inspected}");

out:
    return ret;
}

int im_get_container_filesystem_usage(const char *image_type, const char *id, imagetool_fs_info **fs_usage)
{
    int ret = 0;
    imagetool_fs_info *filesystemusage = NULL;
    const struct bim_type *q = NULL;
    im_container_fs_usage_request *request = NULL;

    if (image_type == NULL || id == NULL || fs_usage == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    q = get_bim_by_type(image_type);
    if (q == NULL) {
        ret = -1;
        goto out;
    }
    if (q->ops->container_fs_usage == NULL) {
        ERROR("Unimplements filesystem usage in %s", image_type);
        goto out;
    }

    request = util_common_calloc_s(sizeof(im_container_fs_usage_request));
    if (request == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }

    if (id != NULL) {
        request->name_id = util_strdup_s(id);
    }

    INFO("Event: {Object: container \'%s\' filesystem info, Type: inspecting}", id != NULL ? id : "");
    ret = q->ops->container_fs_usage(request, &filesystemusage);
    if (ret != 0) {
        ERROR("Failed to get filesystem usage for container %s", id);
        ret = -1;
        goto out;
    }

    *fs_usage = filesystemusage;
    filesystemusage = NULL;
    INFO("Event: {Object: container \'%s\' filesystem info, Type: inspected}", id != NULL ? id : "");

out:
    free_im_container_fs_usage_request(request);
    free_imagetool_fs_info(filesystemusage);
    return ret;
}

int im_remove_broken_rootfs(const char *image_type, const char *container_id)
{
    int ret = 0;
    im_delete_rootfs_request *request = NULL;
    struct bim *bim = NULL;

    if (container_id == NULL || image_type == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    bim = bim_get(image_type, NULL, NULL, container_id);
    if (bim == NULL) {
        ERROR("Failed to init bim when deleting broken rootfs %s", container_id);
        return -1;
    }

    if (bim->ops->delete_broken_rf == NULL) {
        ERROR("Unimplements delete in %s", bim->type);
        ret = -1;
        goto out;
    }

    request = util_common_calloc_s(sizeof(im_delete_rootfs_request));
    if (request == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }
    request->name_id = util_strdup_s(container_id);

    ret = bim->ops->delete_broken_rf(request);
    if (ret != 0) {
        ERROR("Failed to delete rootfs for container %s", container_id);
        ret = -1;
        goto out;
    }

out:
    bim_put(bim);
    free_im_delete_request(request);
    return ret;
}

int im_remove_container_rootfs(const char *image_type, const char *container_id)
{
    int ret = 0;
    im_delete_rootfs_request *request = NULL;
    struct bim *bim = NULL;

    if (container_id == NULL || image_type == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    bim = bim_get(image_type, NULL, NULL, container_id);
    if (bim == NULL) {
        ERROR("Failed to init bim for container %s", container_id);
        ret = -1;
        goto out;
    }
    if (bim->ops->delete_rf == NULL) {
        ERROR("Unimplements delete in %s", bim->type);
        goto out;
    }

    request = util_common_calloc_s(sizeof(im_delete_rootfs_request));
    if (request == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }
    request->name_id = util_strdup_s(container_id);

    EVENT("Event: {Object: %s, Type: removeing rootfs}", container_id);
    ret = bim->ops->delete_rf(request);
    if (ret != 0) {
        ERROR("Failed to delete rootfs for container %s", container_id);
        ret = -1;
        goto out;
    }
    EVENT("Event: {Object: %s, Type: removed rootfs}", container_id);

out:
    bim_put(bim);
    free_im_delete_request(request);
    return ret;
}

void free_im_container_fs_usage_request(im_container_fs_usage_request *request)
{
    if (request == NULL) {
        return;
    }

    free(request->name_id);
    request->name_id = NULL;
    free(request);
}

void free_im_prepare_request(im_prepare_request *request)
{
    if (request == NULL) {
        return;
    }

    free(request->image_name);
    request->image_name = NULL;
    free(request->container_id);
    request->container_id = NULL;
    free(request->rootfs);
    request->rootfs = NULL;
    free(request->image_type);
    request->image_type = NULL;
    free(request->mount_label);
    request->mount_label = NULL;

    free_json_map_string_string(request->storage_opt);
    request->storage_opt = NULL;

    free(request);
}

void free_im_mount_request(im_mount_request *request)
{
    if (request == NULL) {
        return;
    }

    free(request->name_id);
    request->name_id = NULL;
    free(request);
}

void free_im_delete_request(im_delete_rootfs_request *request)
{
    if (request == NULL) {
        return;
    }

    free(request->name_id);
    request->name_id = NULL;
    free(request);
}

void free_im_umount_request(im_umount_request *request)
{
    if (request == NULL) {
        return;
    }

    free(request->name_id);
    request->name_id = NULL;
    free(request);
}

int im_umount_container_rootfs(const char *image_type, const char *image_name, const char *container_id)
{
    int ret = 0;
    struct bim *bim = NULL;
    im_umount_request *request = NULL;

    if (container_id == NULL || image_type == NULL || image_name == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    bim = bim_get(image_type, image_name, NULL, container_id);
    if (bim == NULL) {
        ERROR("Failed to init bim for container %s", container_id);
        ret = -1;
        goto out;
    }
    if (bim->ops->umount_rf == NULL) {
        ERROR("Unimplements umount in %s", bim->type);
        goto out;
    }

    request = (im_umount_request *)util_common_calloc_s(sizeof(im_umount_request));
    if (request == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }
    request->force = false;
    request->name_id = bim->container_id;
    bim->container_id = NULL;

    EVENT("Event: {Object: %s, Type: umounting rootfs}", container_id);
    ret = bim->ops->umount_rf(request);
    if (ret != 0) {
        ERROR("Failed to umount rootfs for container %s", container_id);
        ret = -1;
        goto out;
    }
    EVENT("Event: {Object: %s, Type: umounted rootfs}", container_id);

out:
    bim_put(bim);
    free_im_umount_request(request);
    return ret;
}

int im_mount_container_rootfs(const char *image_type, const char *image_name, const char *container_id)
{
    int ret = 0;
    struct bim *bim = NULL;
    im_mount_request *request = NULL;

    if (image_name == NULL || container_id == NULL || image_type == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    bim = bim_get(image_type, image_name, NULL, container_id);
    if (bim == NULL) {
        ERROR("Failed to init bim for container %s", container_id);
        ret = -1;
        goto out;
    }
    if (bim->ops->mount_rf == NULL) {
        ERROR("Unimplements mount in %s", bim->type);
        goto out;
    }

    request = util_common_calloc_s(sizeof(im_mount_request));
    if (request == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }
    request->name_id = util_strdup_s(container_id);

    EVENT("Event: {Object: %s, Type: mounting rootfs}", container_id);
    ret = bim->ops->mount_rf(request);
    if (ret != 0) {
        ERROR("Failed to mount rootfs for container %s", container_id);
        ret = -1;
        goto out;
    }
    EVENT("Event: {Object: %s, Type: mounted rootfs}", container_id);

out:
    bim_put(bim);
    free_im_mount_request(request);
    return ret;
}

char *im_get_image_type(const char *image, const char *external_rootfs)
{
    const char *image_name = NULL;
    const struct bim_type *bim_type = NULL;

    image_name = (external_rootfs != NULL) ? external_rootfs : image;
    if (image_name == NULL) {
        ERROR("Should specify the image name or external rootfs");
        return NULL;
    }

    bim_type = bim_query(image_name);
    if (bim_type == NULL) {
        ERROR("Failed to query type of image %s", image_name);
        isulad_set_error_message("No such image:%s", image_name);
        return NULL;
    }

    return util_strdup_s(bim_type->image_type);
}

bool im_config_image_exist(const char *image_name)
{
    const struct bim_type *bim_type = NULL;

    if (image_name == NULL) {
        ERROR("Invalid input arguments");
        isulad_set_error_message("Invalid input arguments");
        return false;
    }

    bim_type = bim_query(image_name);
    if (bim_type == NULL) {
        ERROR("Config image %s not exist", image_name);
        isulad_set_error_message("Image %s not exist", image_name);
        return false;
    }

    return true;
}

int im_merge_image_config(const char *image_type, const char *image_name, container_config *container_spec)
{
    int ret = 0;
    struct bim *bim = NULL;

    // there is no need to judge the image name as empty,
    // because the image name of external type allows it to be empty.
    if (container_spec == NULL || image_type == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    bim = bim_get(image_type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim of image %s", image_type);
        ret = -1;
        goto out;
    }
    if (bim->ops->merge_conf == NULL) {
        ERROR("Unimplements merge config in %s", bim->type);
        goto out;
    }

    ret = bim->ops->merge_conf(image_name, container_spec);
    if (ret != 0) {
        ERROR("Failed to merge image %s config", image_name);
        ret = -1;
        goto out;
    }

out:
    bim_put(bim);
    return ret;
}

int im_get_user_conf(const char *image_type, const char *basefs, host_config *hc, const char *userstr,
                     const oci_runtime_config_linux *config, defs_process_user *puser)
{
    int ret = 0;
    struct bim *bim = NULL;

    if (basefs == NULL || hc == NULL || image_type == NULL || puser == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    bim = bim_get(image_type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim for image type: %s", image_type);
        ret = -1;
        goto out;
    }
    if (bim->ops->get_user_conf == NULL) {
        ERROR("Unimplements get user config in %s", bim->type);
        goto out;
    }

    ret = bim->ops->get_user_conf(basefs, hc, userstr, config, puser);
    if (ret != 0) {
        ERROR("Failed to get user config");
        ret = -1;
        goto out;
    }

out:
    bim_put(bim);
    return ret;
}

static int append_images_to_response(im_list_response *response, imagetool_images_list *images_in)
{
    int ret = 0;
    size_t images_num = 0;
    size_t old_num = 0;
    imagetool_image_summary **tmp = NULL;
    size_t i = 0;
    size_t new_size = 0;
    size_t old_size = 0;

    if (images_in == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        ret = -1;
        goto out;
    }

    if (response->images == NULL) {
        response->images = util_common_calloc_s(sizeof(imagetool_images_list));
        if (response->images == NULL) {
            ERROR("Memeory out");
            ret = -1;
            goto out;
        }
    }

    images_num = images_in->images_len;
    // no images need to append
    if (images_num == 0) {
        goto out;
    }
    if (images_num > SIZE_MAX / sizeof(imagetool_image_summary *) - response->images->images_len) {
        ERROR("Too many images to append!");
        ret = -1;
        goto out;
    }

    old_num = response->images->images_len;

    new_size = (old_num + images_num) * sizeof(imagetool_image_summary *);
    old_size = old_num * sizeof(imagetool_image_summary *);
    ret = util_mem_realloc((void **)(&tmp), new_size, response->images->images, old_size);
    if (ret != 0) {
        ERROR("Failed to realloc memory for append images");
        ret = -1;
        goto out;
    }
    response->images->images = tmp;
    for (i = 0; i < images_num; i++) {
        response->images->images[old_num + i] = images_in->images[i];
        images_in->images[i] = NULL;
        images_in->images_len--;
        response->images->images_len++;
    }

out:
    return ret;
}

int im_list_images(const im_list_request *request, im_list_response **response)
{
    size_t i;
    imagetool_images_list *images_tmp = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Empty arguments");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_list_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    INFO("Event: {Object: list images, Type: listing}");

    for (i = 0; i < g_numbims; i++) {
        if (g_bims[i].ops->list_ims == NULL) {
            DEBUG("bim %s umimplements list images operator", g_bims[i].image_type);
            continue;
        }
        int ret = g_bims[i].ops->list_ims(request, &images_tmp);
        if (ret != 0) {
            ERROR("Failed to list all images with type:%s", g_bims[i].image_type);
            continue;
        }
        ret = append_images_to_response(*response, images_tmp);
        if (ret != 0) {
            ERROR("Failed to append images with type:%s", g_bims[i].image_type);
        }
        free_imagetool_images_list(images_tmp);
        images_tmp = NULL;
    }

    INFO("Event: {Object: list images, Type: listed}");

    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }

    return 0;
}

void free_im_list_request(im_list_request *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free(ptr->filter.image.image);
    ptr->filter.image.image = NULL;

    filters_args_free(ptr->image_filters);
    ptr->image_filters = NULL;
    free(ptr);
}

void free_im_list_response(im_list_response *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free_imagetool_images_list(ptr->images);
    ptr->images = NULL;
    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

static bool check_im_pull_args(const im_pull_request *req, im_pull_response * const *resp)
{
    if (req == NULL || resp == NULL) {
        ERROR("Request or response is NULL");
        return false;
    }
    if (req->image == NULL) {
        ERROR("Empty image required");
        isulad_set_error_message("Empty image required");
        return false;
    }

    if (req->type == NULL) {
        ERROR("Empty type required");
        isulad_set_error_message("Empty type required");
        return false;
    }
    return true;
}

int im_pull_image(const im_pull_request *request, stream_func_wrapper *stream, im_pull_response **response)
{
    int ret = -1;
    struct bim *bim = NULL;
    im_pull_response *tmp_res = NULL;

    DAEMON_CLEAR_ERRMSG();

    if (!check_im_pull_args(request, response)) {
        return ret;
    }

    tmp_res = (im_pull_response *)util_common_calloc_s(sizeof(im_pull_response));
    if (tmp_res == NULL) {
        ERROR("Out of memory");
        goto out;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type: %s", request->type);
        goto out;
    }

    if (bim->ops->pull_image == NULL) {
        ERROR("Unimplements pull image in %s", bim->type);
        goto out;
    }

    EVENT("Event: {Object: %s, Type: Pulling}", request->image);
    ret = bim->ops->pull_image(request, stream, tmp_res);
    if (ret != 0) {
        ERROR("Pull image %s failed", request->image);
        ret = -1;
        goto out;
    }
    EVENT("Event: {Object: %s, Type: Pulled}", request->image);

out:
    bim_put(bim);
    if (ret != 0 && tmp_res != NULL && g_isulad_errmsg != NULL) {
        tmp_res->errmsg = util_strdup_s(g_isulad_errmsg);
    }
    DAEMON_CLEAR_ERRMSG();
    *response = tmp_res;

    return ret;
}

void free_im_pull_request(im_pull_request *req)
{
    if (req == NULL) {
        return;
    }
    free(req->type);
    req->type = NULL;
    free(req->image);
    req->image = NULL;
    util_free_sensitive_string(req->username);
    req->username = NULL;
    util_free_sensitive_string(req->password);
    req->password = NULL;
    util_free_sensitive_string(req->auth);
    req->auth = NULL;
    util_free_sensitive_string(req->server_address);
    req->server_address = NULL;
    util_free_sensitive_string(req->registry_token);
    req->registry_token = NULL;
    util_free_sensitive_string(req->identity_token);
    req->identity_token = NULL;
    free(req);
}

void free_im_pull_response(im_pull_response *resp)
{
    if (resp == NULL) {
        return;
    }
    free(resp->image_ref);
    resp->image_ref = NULL;
    free(resp->errmsg);
    resp->errmsg = NULL;
    free(resp);
}

int im_import_image(const im_import_request *request, char **id)
{
    int ret = -1;
    struct bim *bim = NULL;

    if (request == NULL || id == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    if (request->file == NULL || request->tag == NULL) {
        ERROR("Import image requires image tarball file path");
        isulad_set_error_message("Import image requires image tarball file path");
        goto pack_response;
    }

    // Support image type oci only currently.
    bim = bim_get(IMAGE_TYPE_OCI, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", IMAGE_TYPE_OCI);
        goto pack_response;
    }
    if (bim->ops->import == NULL) {
        ERROR("Unimplements import in %s", IMAGE_TYPE_OCI);
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: importing}", request->file);

    ret = bim->ops->import(request, id);
    if (ret != 0) {
        ERROR("Failed to import from %s with tag %s", request->file, request->tag);
        ret = -1;
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: imported}", request->file);

pack_response:

    bim_put(bim);
    return ret;
}

void free_im_import_request(im_import_request *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->file);
    ptr->file = NULL;

    free(ptr->tag);
    ptr->file = NULL;

    free(ptr);
}

void free_im_import_response(im_import_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->id);
    ptr->id = NULL;

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

int im_load_image(const im_load_request *request, im_load_response **response)
{
    int ret = -1;
    struct bim *bim = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_load_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (request->file == NULL) {
        ERROR("Load image requires image tarball file path");
        isulad_set_error_message("Load image requires image tarball file path");
        goto pack_response;
    }

    if (request->type == NULL) {
        ERROR("Missing image type");
        isulad_set_error_message("Missing image type");
        goto pack_response;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", request->type);
        goto pack_response;
    }
    if (bim->ops->load_image == NULL) {
        ERROR("Unimplements load image in %s", bim->type);
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: loading}", request->file);

    ret = bim->ops->load_image(request);
    if (ret != 0) {
        // request->tag may be empty
        ERROR("Failed to load image from %s with type %s", request->file, request->type);
        ret = -1;
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: loaded}", request->file);

pack_response:
    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }

    bim_put(bim);
    return ret;
}

void free_im_load_request(im_load_request *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->file);
    ptr->file = NULL;

    free(ptr->tag);
    ptr->file = NULL;

    free(ptr->type);
    ptr->type = NULL;

    free(ptr);
}

void free_im_load_response(im_load_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

static bool check_login_request(const im_login_request *request)
{
    if (request == NULL) {
        ERROR("Invalid input arguments");
        return false;
    }

    if (request->server == NULL) {
        ERROR("Login requires server address");
        isulad_set_error_message("Login requires server address");
        return false;
    }

    if (request->type == NULL) {
        ERROR("Login requires image type");
        isulad_set_error_message("Login requires image type");
        return false;
    }

    if (request->username == NULL || request->password == NULL) {
        ERROR("Missing username or password");
        isulad_set_error_message("Missing username or password");
        return false;
    }
    return true;
}

int im_login(const im_login_request *request, im_login_response **response)
{
    int ret = -1;
    struct bim *bim = NULL;

    if (response == NULL) {
        ERROR("Empty response");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_login_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (!check_login_request(request)) {
        goto pack_response;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", request->type);
        goto pack_response;
    }

    if (bim->ops->login == NULL) {
        ERROR("Unimplements login in %s", bim->type);
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: logining}", request->server);

    ret = bim->ops->login(request);
    if (ret != 0) {
        ERROR("Failed to login %s", request->server);
        ret = -1;
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: logined}", request->server);

pack_response:
    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }

    bim_put(bim);
    return ret;
}

void free_im_login_request(im_login_request *ptr)
{
    if (ptr == NULL) {
        return;
    }

    util_free_sensitive_string(ptr->username);
    ptr->username = NULL;

    util_free_sensitive_string(ptr->password);
    ptr->password = NULL;

    free(ptr->type);
    ptr->type = NULL;

    util_free_sensitive_string(ptr->server);
    ptr->server = NULL;

    free(ptr);
}

void free_im_login_response(im_login_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

static bool check_logout_request(const im_logout_request *request)
{
    if (request == NULL) {
        ERROR("Invalid input arguments");
        return false;
    }

    if (request->server == NULL) {
        ERROR("Logout requires server address");
        isulad_set_error_message("Logout requires server address");
        return false;
    }

    if (request->type == NULL) {
        ERROR("Logout requires image type");
        isulad_set_error_message("Logout requires image type");
        return false;
    }
    return true;
}

int im_logout(const im_logout_request *request, im_logout_response **response)
{
    int ret = -1;
    struct bim *bim = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Empty response");
        return -1;
    }

    if (request->type == NULL || request->server == NULL) {
        ERROR("Empty type or server");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_logout_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (!check_logout_request(request)) {
        goto pack_response;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", request->type);
        goto pack_response;
    }

    if (bim->ops->logout == NULL) {
        ERROR("Unimplements logout in %s", bim->type);
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: logouting}", request->server);

    ret = bim->ops->logout(request);
    if (ret != 0) {
        ERROR("Failed to logout %s", request->server);
        ret = -1;
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: logouted}", request->server);

pack_response:
    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }

    bim_put(bim);
    return ret;
}

void free_im_logout_request(im_logout_request *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->type);
    ptr->type = NULL;

    free(ptr->server);
    ptr->server = NULL;

    free(ptr);
}

void free_im_logout_response(im_logout_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

int im_rm_image(const im_rmi_request *request, im_remove_response **response)
{
    int ret = -1;
    char *image_ref = NULL;
    const struct bim_type *bim_type = NULL;
    struct bim *bim = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_remove_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (request->image.image == NULL) {
        ERROR("remove image requires image ref");
        isulad_set_error_message("remove image requires image ref");
        goto pack_response;
    }

    image_ref = util_strdup_s(request->image.image);

    EVENT("Event: {Object: %s, Type: image removing}", image_ref);

    bim_type = bim_query(image_ref);
    if (bim_type == NULL) {
        ERROR("No such image:%s", image_ref);
        isulad_set_error_message("No such image:%s", image_ref);
        goto pack_response;
    }

    bim = bim_get(bim_type->image_type, image_ref, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim for image %s", image_ref);
        goto pack_response;
    }
    if (bim->ops->rm_image == NULL) {
        ERROR("Unimplements rm image in %s", bim->type);
        goto pack_response;
    }

    ret = bim->ops->rm_image(request);
    if (ret != 0) {
        ERROR("Failed to remove image %s", image_ref);
        ret = -1;
        goto pack_response;
    }

    EVENT("Event: {Object: %s, Type: image removed}", image_ref);

pack_response:
    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }
    free(image_ref);
    bim_put(bim);
    return ret;
}

int im_tag_image(const im_tag_request *request, im_tag_response **response)
{
    int ret = -1;
    char *src_name = NULL;
    char *dest_name = NULL;
    const struct bim_type *bim_type = NULL;
    struct bim *bim = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_tag_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (request->src_name.image == NULL || request->dest_name.image == NULL) {
        ERROR("remove image requires source image ref and dest image ref");
        isulad_set_error_message("remove image requires source image ref and dest image ref");
        goto pack_response;
    }

    src_name = util_strdup_s(request->src_name.image);
    dest_name = util_strdup_s(request->dest_name.image);

    bim_type = bim_query(src_name);
    if (bim_type == NULL) {
        ERROR("No such image:%s", src_name);
        isulad_set_error_message("No such image:%s", src_name);
        goto pack_response;
    }

    bim = bim_get(bim_type->image_type, src_name, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim for image %s", src_name);
        goto pack_response;
    }
    if (bim->ops->tag_image == NULL) {
        ERROR("Unimplements tag image in %s", bim->type);
        goto pack_response;
    }

    ret = bim->ops->tag_image(request);
    if (ret != 0) {
        ERROR("Failed to tag image %s to %s", src_name, dest_name);
        ret = -1;
        goto pack_response;
    }

pack_response:
    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }
    free(src_name);
    free(dest_name);
    bim_put(bim);
    return ret;
}

void free_im_remove_request(im_rmi_request *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free(ptr->image.image);
    ptr->image.image = NULL;

    free(ptr);
}

void free_im_remove_response(im_remove_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

void free_im_tag_request(im_tag_request *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free(ptr->src_name.image);
    ptr->src_name.image = NULL;
    free(ptr->dest_name.image);
    ptr->dest_name.image = NULL;
    free(ptr);
}

void free_im_tag_response(im_tag_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

static int do_im_inspect_image(struct bim *bim, char **inspected_json)
{
    int ret = 0;
    im_inspect_request *update_request = NULL;

    if (bim->ops->inspect_image == NULL) {
        ERROR("Unimplements inspect image in %s", bim->type);
        ret = -1;
        goto out;
    }
    update_request = util_common_calloc_s(sizeof(im_inspect_request));
    if (update_request == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }
    update_request->image.image = bim->image_name;
    bim->image_name = NULL;

    ret = bim->ops->inspect_image(update_request, inspected_json);
    if (ret != 0) {
        ERROR("Failed to inspect image %s", update_request->image.image);
        ret = -1;
    }

out:
    free_im_inspect_request(update_request);
    return ret;
}

int im_inspect_image(const im_inspect_request *request, im_inspect_response **response)
{
    int ret = 0;
    char *image_ref = NULL;
    char *inspected_json = NULL;
    const struct bim_type *bim_type = NULL;
    struct bim *bim = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    *response = util_common_calloc_s(sizeof(im_inspect_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (request->image.image == NULL) {
        ERROR("inspect image requires image ref");
        isulad_set_error_message("inspect image requires image ref");
        ret = -1;
        goto pack_response;
    }

    image_ref = util_strdup_s(request->image.image);

    INFO("Event: {Object: %s, Type: image inspecting}", image_ref);

    bim_type = bim_query(image_ref);
    if (bim_type == NULL) {
        ERROR("No such image:%s", image_ref);
        isulad_set_error_message("No such image:%s", image_ref);
        ret = -1;
        goto pack_response;
    }

    bim = bim_get(bim_type->image_type, image_ref, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim for image %s", image_ref);
        ret = -1;
        goto pack_response;
    }

    ret = do_im_inspect_image(bim, &inspected_json);
    if (ret != 0) {
        goto pack_response;
    }

    INFO("Event: {Object: %s, Type: image inspected}", image_ref);

pack_response:
    if (g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }
    if (inspected_json != NULL) {
        (*response)->im_inspect_json = util_strdup_s(inspected_json);
    }
    free(image_ref);
    free(inspected_json);
    bim_put(bim);
    return ret;
}

void free_im_inspect_request(im_inspect_request *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free(ptr->image.image);
    ptr->image.image = NULL;

    free(ptr);
}

void free_im_inspect_response(im_inspect_response *ptr)
{
    if (ptr == NULL) {
        return;
    }

    free(ptr->im_inspect_json);
    ptr->im_inspect_json = NULL;

    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}

/*
 * parameters: image type
 * return: error return 0, success return image count
 * */
size_t im_get_image_count(const im_image_count_request *request)
{
    size_t ret = 0;
    const struct bim_type *q = NULL;

    if (request == NULL || request->type == NULL) {
        ERROR("Image type is required");
        goto out;
    }
    q = get_bim_by_type(request->type);
    if (q == NULL) {
        goto out;
    }
    if (q->ops->get_image_count == NULL) {
        ERROR("Get image count umimplements");
        goto out;
    }

    ret = q->ops->get_image_count();

out:
    return ret;
}

void free_im_image_count_request(im_image_count_request *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free(ptr->type);
    ptr->type = NULL;
    free(ptr);
}

#ifdef ENABLE_OCI_IMAGE
int im_container_export(const im_export_request *request)
{
    int ret = 0;
    int nret = 0;
    struct bim *bim = NULL;

    if (request == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    if (request->file == NULL) {
        ERROR("Container export requires output file path");
        ret = -1;
        goto out;
    }
    if (request->name_id == NULL) {
        ERROR("Container export requires container id");
        ret = -1;
        goto out;
    }

    if (request->type == NULL) {
        ERROR("Missing image type");
        ret = -1;
        goto out;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", request->type);
        ret = -1;
        goto out;
    }
    if (bim->ops->export_rf == NULL) {
        ERROR("Unimplements container export in %s", bim->type);
        ret = -1;
        goto out;
    }

    EVENT("Event: {Object: %s, Type: exporting}", request->file);

    nret = bim->ops->export_rf(request);
    if (nret != 0) {
        ERROR("Failed to export container from %s into file %s and type %s", request->name_id, request->file,
              request->type);
        ret = -1;
        goto out;
    }

    EVENT("Event: {Object: %s, Type: exported}", request->name_id);

out:
    bim_put(bim);
    return ret;
}
#else
int im_container_export(const im_export_request *request)
{
    return 0;
}
#endif

#ifdef ENABLE_OCI_IMAGE
char *im_get_rootfs_dir(const im_get_rf_dir_request *request)
{
    char *dir = NULL;
    struct bim *bim = NULL;

    if (request == NULL || request->type == NULL) {
        ERROR("Missing image type");
        return NULL;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", request->type);
        return NULL;
    }

    if (bim->ops->get_dir_rf == NULL) {
        ERROR("Unimplemnts get rootfs dir in %s", bim->type);
        goto out;
    }

    dir = bim->ops->get_dir_rf();

out:
    bim_put(bim);
    return dir;
}
#else
char *im_get_rootfs_dir(const im_get_rf_dir_request *request)
{
    return NULL;
}
#endif

void free_im_export_request(im_export_request *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free(ptr->type);
    ptr->type = NULL;
    free(ptr->file);
    ptr->file = NULL;
    free(ptr->name_id);
    ptr->name_id = NULL;
    free(ptr);
}

static int bims_init(const isulad_daemon_configs *args)
{
    int ret = 0;
    size_t i;

    for (i = 0; i < g_numbims; i++) {
        if (g_bims[i].ops->init == NULL) {
            WARN("Unimplements init in %s", g_bims[i].image_type);
            continue;
        }
        ret = g_bims[i].ops->init(args);
        if (ret != 0) {
            ERROR("Failed to init bim %s", g_bims[i].image_type);
            break;
        }
    }

    return ret;
}

int image_module_init(const isulad_daemon_configs *args)
{
    if (args == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    return bims_init(args);
}

void image_module_exit(void)
{
    size_t i;

    for (i = 0; i < g_numbims; i++) {
        if (g_bims[i].ops->clean_resource == NULL) {
            continue;
        }
        g_bims[i].ops->clean_resource();
        EVENT("Image %s clean resource completed", g_bims[i].image_type);
    }
}

void free_im_status_request(im_status_request *req)
{
    if (req == NULL) {
        return;
    }
    free(req->image.image);
    req->image.image = NULL;

    free(req);
}

void free_im_status_response(im_status_response *req)
{
    if (req == NULL) {
        return;
    }
    free_imagetool_image_status(req->image_info);
    req->image_info = NULL;
    free(req->errmsg);
    req->errmsg = NULL;

    free(req);
}

void free_im_summary_request(im_summary_request *req)
{
    if (req == NULL) {
        return;
    }
    free(req->image.image);
    req->image.image = NULL;

    free(req);
}

void free_im_summary_response(im_summary_response *res)
{
    if (res == NULL) {
        return;
    }
    free_imagetool_image_summary(res->image_summary);
    res->image_summary = NULL;
    free(res->errmsg);
    res->errmsg = NULL;

    free(res);
}

void free_im_fs_info_response(im_fs_info_response *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free_imagetool_fs_info(ptr->fs_info);
    ptr->fs_info = NULL;
    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}
#ifdef ENABLE_IMAGE_SEARCH
void free_im_search_request(im_search_request *req)
{
    if (req == NULL) {
        return;
    }
    free(req->type);
    req->type = NULL;
    free(req->search_name);
    req->search_name = NULL;
    filters_args_free(req->filter);
    req->filter = NULL;
    free(req);
}

void free_im_search_response(im_search_response *ptr)
{
    if (ptr == NULL) {
        return;
    }
    free_imagetool_search_result(ptr->result);
    ptr->result = NULL;
    free(ptr->errmsg);
    ptr->errmsg = NULL;

    free(ptr);
}
#endif

container_inspect_graph_driver *im_graphdriver_get_metadata_by_container_id(const char *id)
{
    if (id == NULL) {
        ERROR("Invalid input arguments for get driver metadata of container");
        return NULL;
    }

#ifdef ENABLE_OCI_IMAGE
    return storage_get_metadata_by_container_id(id);
#else
    return NULL;
#endif
}

struct graphdriver_status *im_graphdriver_get_status(void)
{
#ifdef ENABLE_OCI_IMAGE
    return graphdriver_get_status();
#else
    return NULL;
#endif
}

bool im_oci_image_exist(const char *name)
{
    if (name == NULL) {
        ERROR("Invalid NULL name");
        return false;
    }
#ifdef ENABLE_OCI_IMAGE
    bool ret = true;
    char *resolved_name = NULL;
    int nret;

    nret = im_resolv_image_name(IMAGE_TYPE_OCI, name, &resolved_name);
    if (nret != 0) {
        ERROR("Failed to resolve image name");
        ret = false;
        goto out;
    }
    if (!storage_image_exist(resolved_name)) {
        ERROR("No such image: %s", name);
        ret = false;
        goto out;
    }

out:
    free(resolved_name);
    return ret;
#else
    return false;
#endif
}

void im_free_graphdriver_status(struct graphdriver_status *status)
{
#ifdef ENABLE_OCI_IMAGE
    free_graphdriver_status(status);
#endif
}

int im_prepare_container_rootfs(const im_prepare_request *request, char **real_rootfs)
{
    int ret = 0;
    int nret = 0;
    struct bim *bim = NULL;

    if (request == NULL || real_rootfs == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    if (request->container_id == NULL) {
        ERROR("Container prepare need container id");
        ret = -1;
        goto out;
    }

    if (request->image_type == NULL) {
        ERROR("Missing image type");
        ret = -1;
        goto out;
    }

    bim = bim_get(request->image_type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type:%s", request->image_type);
        ret = -1;
        goto out;
    }
    if (bim->ops->prepare_rf == NULL) {
        ERROR("Unimplements container prepare in %s", bim->type);
        ret = -1;
        goto out;
    }

    EVENT("Event: {Object: %s, Type: preparing rootfs with image %s}", request->container_id,
          request->image_name ? request->image_name : "none");
    nret = bim->ops->prepare_rf(request, real_rootfs);
    if (nret != 0) {
        ERROR("Failed to prepare container rootfs %s with image %s type %s", request->container_id,
              request->image_name ? request->image_name : "none", request->image_type);
        ret = -1;
        goto out;
    }

    EVENT("Event: {Object: %s, Type: prepared rootfs with image %s}", request->container_id,
          request->image_name ? request->image_name : "none");

out:
    bim_put(bim);
    return ret;
}

int im_image_summary(im_summary_request *request, im_summary_response **response)
{
    int ret = -1;
    char *image_ref = NULL;
    const struct bim_type *bim_type = NULL;
    struct bim *bim = NULL;

    if (request == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    *response = (im_summary_response *)util_common_calloc_s(sizeof(im_summary_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    if (request->image.image == NULL) {
        ERROR("get image summary requires image ref");
        isulad_set_error_message("get image summary requires image ref");
        goto pack_response;
    }

    image_ref = util_strdup_s(request->image.image);

    bim_type = bim_query(image_ref);
    if (bim_type == NULL) {
        ERROR("No such image:%s", image_ref);
        isulad_set_error_message("No such image:%s", image_ref);
        goto pack_response;
    }

    bim = bim_get(bim_type->image_type, image_ref, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim for image %s", image_ref);
        goto pack_response;
    }
    if (bim->ops->image_summary == NULL) {
        ERROR("Unimplements image status in %s", bim->type);
        goto pack_response;
    }

    ret = bim->ops->image_summary(request, *response);
    if (ret != 0) {
        ERROR("Failed to get summary of image %s", image_ref);
        ret = -1;
    }

pack_response:
    if (g_isulad_errmsg != NULL) {
        free((*response)->errmsg);
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }
    free(image_ref);
    bim_put(bim);
    return ret;
}

#ifdef ENABLE_IMAGE_SEARCH
static bool check_im_search_args(const im_search_request *req, im_search_response * const *resp)
{
    if (req == NULL || resp == NULL) {
        ERROR("Request or response is NULL");
        return false;
    }

    if (req->search_name == NULL || strcmp(req->search_name, "") == 0) {
        ERROR("Empty search name required");
        isulad_set_error_message("Empty search name required");
        return false;
    }

    if (req->limit < MIN_LIMIT || req->limit > MAX_LIMIT) {
        ERROR("Limit %d is outside the range of [1, 100]", req->limit);
        isulad_set_error_message("Limit is outside the range of [1, 100]");
        return false;
    }
    return true;
}

static bool search_image_match_filter(image_search_image *image, struct filters_args *filters)
{
    bool ret = true;
    char **star = NULL;
    const char *true_flag = "true";
    const char *false_flag = "false";
    unsigned int star_num;
    const char *match_flag = NULL;

    match_flag = image->is_automated ? true_flag : false_flag;
    if (!filters_args_match(filters, "is-automated", match_flag)) {
        return false;
    }

    match_flag = image->is_official ? true_flag : false_flag;
    if (!filters_args_match(filters, "is-official", match_flag)) {
        return false;
    }

    star = filters_args_get(filters, "stars");
    if (star != NULL && (util_safe_uint(*star, &star_num) != 0 || image->star_count < star_num)) {
        ret = false;
    }

    util_free_array(star);
    return ret;
}

static int append_result_to_response(struct filters_args *filters, imagetool_search_result *result,
                                     im_search_response *response)
{
    size_t i = 0;
    size_t old_results_len = 0;
    size_t new_results_len = 0;
    image_search_image **tmp_array = NULL;
    image_search_image *tmp;

    if (result == NULL || response == NULL) {
        ERROR("Invalid input arguments");
        return -1;
    }

    if (response->result == NULL) {
        response->result = util_common_calloc_s(sizeof(imagetool_search_result));
        if (response->result == NULL) {
            ERROR("Out of memeory");
            return -1;
        }
    }

    old_results_len = result->results_len;

    if (old_results_len == 0) {
        return 0;
    }
    if (old_results_len > MAX_LIMIT) {
        ERROR("Too many search results to append!");
        return -1;
    }

    response->result->num_pages = result->num_pages;
    response->result->num_results = result->num_results;
    response->result->page = result->page;
    response->result->page_size = result->page_size;
    response->result->page_size = result->page_size;
    response->result->query = util_strdup_s(result->query);

    tmp_array = (image_search_image **)util_smart_calloc_s(sizeof(image_search_image *), old_results_len);
    if (tmp_array == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    for (i = 0; i < old_results_len; i++) {
        if (filters != NULL && !search_image_match_filter(result->results[i], filters)) {
            continue;
        }
        tmp = util_common_calloc_s(sizeof(image_search_image));
        if (tmp == NULL) {
            ERROR("Out of memory");
            goto err_out;
        }

        tmp->description = util_strdup_s(result->results[i]->description);
        tmp->is_automated = result->results[i]->is_automated;
        tmp->is_official = result->results[i]->is_official;
        tmp->is_trusted = result->results[i]->is_trusted;
        tmp->name = util_strdup_s(result->results[i]->name);
        tmp->pull_count = result->results[i]->pull_count;
        tmp->star_count = result->results[i]->star_count;
        tmp_array[new_results_len] = tmp;
        tmp = NULL;
        new_results_len++;
    }
    response->result->results = tmp_array;
    response->result->results_len = new_results_len;

    return 0;
err_out:
    for (i = 0; i < new_results_len; i++) {
        free_image_search_image(tmp_array[i]);
    }
    free(tmp_array);
    return -1;
}

int im_search_images(im_search_request *request, im_search_response **response)
{
    int ret = 0;
    struct bim *bim = NULL;
    imagetool_search_result *result = NULL;

    DAEMON_CLEAR_ERRMSG();

    if (!check_im_search_args(request, response)) {
        return ret;
    }

    *response = (im_search_response *)util_common_calloc_s(sizeof(im_search_response));
    if (*response == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    bim = bim_get(request->type, NULL, NULL, NULL);
    if (bim == NULL) {
        ERROR("Failed to init bim, image type: %s", request->type);
        return -1;
    }

    if (bim->ops->search_image == NULL) {
        ERROR("Unimplements search image in %s", bim->type);
        ret = -1;
        goto out;
    }

    EVENT("Event: {Object: %s, Type: Searching}", request->search_name);
    ret = bim->ops->search_image(request, &result);
    if (ret != 0) {
        ERROR("Search image %s failed", request->search_name);
        ret = -1;
        goto out;
    }

    ret = append_result_to_response(request->filter, result, *response);
    if (ret != 0) {
        ERROR("Failed to append search %s result to response", request->search_name);
        ret = -1;
        goto out;
    }
    EVENT("Event: {Object: %s, Type: Searched}", request->search_name);

out:
    bim_put(bim);
    if (ret != 0 && g_isulad_errmsg != NULL) {
        (*response)->errmsg = util_strdup_s(g_isulad_errmsg);
    }
    DAEMON_CLEAR_ERRMSG();
    if (result != NULL) {
        free_imagetool_search_result(result);
    }
    return ret;
}
#endif
