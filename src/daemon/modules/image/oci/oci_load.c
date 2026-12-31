/******************************************************************************
* Copyright (c) Huawei Technologies Co., Ltd. 2020-2023. All rights reserved.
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
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "oci_load.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <isula_libutils/auto_cleanup.h>
#include <isula_libutils/image_manifest_items.h>
#include <isula_libutils/json_common.h>
#include <isula_libutils/oci_image_content_descriptor.h>
#include <isula_libutils/oci_image_manifest.h>
#include <isula_libutils/oci_image_spec.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "utils.h"
#include "path.h"
#include "isula_libutils/log.h"
#include "util_archive.h"
#include "storage.h"
#include "sha256.h"
#include "mediatype.h"
#include "utils_images.h"
#include "err_msg.h"
#include "io_wrapper.h"
#include "utils_array.h"
#include "utils_file.h"
#include "utils_verify.h"
#include "oci_image.h"
#include "isulad_config.h"

#define MANIFEST_BIG_DATA_KEY "manifest"
#define OCI_SCHEMA_VERSION 2
#define LOAD_UNPACK_MAX_DEPTH 64
#define LAYER_FD_PATH_SIZE sizeof("/proc/self/fd/2147483647")

static image_manifest_items_element **load_manifest(const char *fname, size_t *length)
{
    image_manifest_items_container *tmp_items = NULL;
    image_manifest_items_element **manifest = NULL;
    parser_error err = NULL;

    if (fname == NULL || length == NULL) {
        return NULL;
    }

    if (util_check_json_depth_file(fname) != 0) {
        ERROR("Invalid manifest file %s, unreadable or json nested too deep", fname);
        goto out;
    }

    tmp_items = image_manifest_items_container_parse_file(fname, NULL, &err);
    if (tmp_items == NULL) {
        ERROR("Parse manifest %s err:%s", fname, err);
        goto out;
    }

    *length = tmp_items->len;
    manifest = tmp_items->items;
    tmp_items->len = 0;
    tmp_items->items = NULL;
out:
    free(err);
    free_image_manifest_items_container(tmp_items);
    return manifest;
}

static oci_image_spec *load_image_config(const char *fname)
{
    oci_image_spec *config = NULL;
    parser_error err = NULL;

    if (fname == NULL) {
        return NULL;
    }

    if (util_check_json_depth_file(fname) != 0) {
        ERROR("Invalid image config file %s, unreadable or json nested too deep", fname);
        return NULL;
    }

    config = oci_image_spec_parse_file(fname, NULL, &err);
    if (config == NULL) {
        ERROR("Parse image config file %s err:%s", fname, err);
    }

    free(err);
    return config;
}

static ssize_t load_image_archive_io_read(void *context, void *buf, size_t buf_len)
{
    int *read_fd = (int *)context;

    return util_read_nointr(*read_fd, buf, buf_len);
}

static int load_image_archive_io_close(void *context, char **err)
{
    int *read_fd = (int *)context;

    close(*read_fd);
    free(read_fd);
    return 0;
}

static int file_read_wrapper(const char *image_data_path, struct io_read_wrapper *reader)
{
    int ret = 0;
    int *fd_ptr = NULL;

    fd_ptr = util_common_calloc_s(sizeof(int));
    if (fd_ptr == NULL) {
        ERROR("Memory out");
        return -1;
    }

    *fd_ptr = util_open(image_data_path, O_RDONLY, 0);
    if (*fd_ptr == -1) {
        ERROR("Failed to open layer data %s", image_data_path);
        ret = -1;
        goto out;
    }

    reader->context = fd_ptr;
    fd_ptr = NULL;
    reader->read = load_image_archive_io_read;
    reader->close = load_image_archive_io_close;

out:
    free(fd_ptr);
    return ret;
}

static void oci_load_free_layer(load_layer_blob_t *l)
{
    if (l == NULL) {
        return;
    }

    if (l->chain_id != NULL) {
        free(l->chain_id);
        l->chain_id = NULL;
    }

    if (l->diff_id != NULL) {
        free(l->diff_id);
        l->diff_id = NULL;
    }

    if (l->fpath != NULL) {
        free(l->fpath);
        l->fpath = NULL;
    }
    free(l);
}

static void oci_load_free_image(load_image_t *im)
{
    size_t i = 0;

    if (im == NULL) {
        return;
    }

    if (im->config_fd >= 0) {
        close(im->config_fd);
        im->config_fd = -1;
    }

    if (im->config_fpath != NULL) {
        free(im->config_fpath);
        im->config_fpath = NULL;
    }

    if (im->im_id != NULL) {
        free(im->im_id);
        im->im_id = NULL;
    }

    if (im->im_digest != NULL) {
        free(im->im_digest);
        im->im_digest = NULL;
    }

    if (im->manifest_fpath != NULL) {
        free(im->manifest_fpath);
        im->manifest_fpath = NULL;
    }

    if (im->manifest_digest != NULL) {
        free(im->manifest_digest);
        im->manifest_digest = NULL;
    }

    util_free_array_by_len(im->repo_tags, im->repo_tags_len);

    if (im->layers != NULL) {
        for (; i < im->layers_len; i++) {
            oci_load_free_layer(im->layers[i]);
        }
        free(im->layers);
    }

    free_oci_image_manifest(im->manifest);
    free(im);
}

// The caller has already acquired the new hold. IDs live until the layer array is freed.
static int replace_layer_hold(const char **held, const char *id)
{
    const char *previous = *held;
    *held = id;
    if (previous != NULL && storage_dec_hold_refs(previous) != 0) {
        ERROR("Failed to release hold on layer %s", previous);
        return -1;
    }
    return 0;
}

static void do_free_load_image(load_image_t *im, bool rollback)
{
    char *load_error = NULL;

    if (im == NULL) {
        return;
    }

    load_error = isula_transfer_ptr(g_isulad_errmsg);
    // Let storage check other users of the new layers, but keep the last
    // reused layer held so chain deletion cannot walk into the old prefix.
    if (im->registered_top != NULL && storage_dec_hold_refs(im->registered_top) != 0) {
        ERROR("Failed to release hold on layer %s", im->registered_top);
    } else if (rollback && im->registered_top != NULL && storage_layer_chain_delete(im->registered_top) != 0) {
        ERROR("Failed to roll back layers for image %s", im->im_id);
    }
    if (im->reused_parent != NULL && storage_dec_hold_refs(im->reused_parent) != 0) {
        ERROR("Failed to release hold on reused layer %s", im->reused_parent);
    }
    DAEMON_CLEAR_ERRMSG();
    g_isulad_errmsg = load_error;
    oci_load_free_image(im);
}

static char **str_array_copy(char **arr, size_t len)
{
    char **str_arr = NULL;
    size_t i = 0;

    str_arr = util_smart_calloc_s(sizeof(char *), len);
    if (str_arr == NULL) {
        ERROR("Out of memory");
        return NULL;
    }

    for (; i < len; i++) {
        str_arr[i] = util_strdup_s(arr[i]);
    }

    return str_arr;
}

static char *oci_load_calc_chain_id(char *parent_chain_id, char *diff_id)
{
    int sret = 0;
    char tmp_buffer[MAX_ID_BUF_LEN] = { 0 };
    char *digest = NULL;
    char *full_digest = NULL;

    if (parent_chain_id == NULL || diff_id == NULL) {
        ERROR("Invalid NULL param");
        return NULL;
    }

    if (strlen(diff_id) <= strlen(SHA256_PREFIX)) {
        ERROR("Invalid diff id %s found when calc chain id", diff_id);
        return NULL;
    }

    if (strlen(parent_chain_id) == 0) {
        return util_strdup_s(diff_id);
    }

    if (strlen(parent_chain_id) <= strlen(SHA256_PREFIX)) {
        ERROR("Invalid parent chain id %s found when calc chain id", parent_chain_id);
        return NULL;
    }

    sret = snprintf(tmp_buffer, sizeof(tmp_buffer), "%s+%s", parent_chain_id + strlen(SHA256_PREFIX),
                    diff_id + strlen(SHA256_PREFIX));
    if (sret < 0 || (size_t)sret >= sizeof(tmp_buffer)) {
        ERROR("Failed to sprintf chain id original string");
        return NULL;
    }

    digest = sha256_digest_str(tmp_buffer);
    if (digest == NULL) {
        ERROR("Failed to calculate chain id");
        goto out;
    }

    full_digest = util_full_digest(digest);

out:
    free(digest);
    return full_digest;
}

static int layer_fd_path(int fd, char *path, size_t len)
{
    int n = snprintf(path, len, "/proc/self/fd/%d", fd);
    if (n < 0 || (size_t)n >= len) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

// Keep the named fallback under the load workdir so even a failed unlink is
// covered by normal load cleanup and daemon startup cleanup.
static int open_snapshot_file(const char *workdir)
{
    __isula_auto_free char *path = NULL;
    __isula_auto_close int fd = -1;

#ifdef O_TMPFILE
    fd = open(workdir, O_TMPFILE | O_EXCL | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd >= 0) {
        return isula_transfer_fd(fd);
    }
#endif
    path = util_path_join(workdir, "layer-XXXXXX");
    if (path == NULL) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = mkostemp(path, O_CLOEXEC);
    if (fd < 0 || unlink(path) != 0) {
        return -1;
    }
    return isula_transfer_fd(fd);
}

static int copy_layer_data(int src, int dst, off_t size)
{
    char buf[BUFSIZ];

#ifdef FICLONE
    // Reflinks share extents until either file is modified. FICLONE is
    // optional, so a filesystem without clone support can still load images.
    if (ioctl(dst, FICLONE, src) == 0) {
        return 0;
    }
#endif
    // Bound the fallback by the size recorded at preflight.
    while (size > 0) {
        size_t len = size > (off_t)sizeof(buf) ? sizeof(buf) : (size_t)size;
        ssize_t n = util_read_nointr(src, buf, len);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        if (util_write_nointr_in_total(dst, buf, (size_t)n) != n) {
            return -1;
        }
        size -= n;
    }
    return 0;
}

// Only the current layer needs a snapshot. Close its writer before verification.
static int snapshot_layer(int src, off_t size, const char *workdir, char *fd_path, size_t len)
{
    __isula_auto_close int writer = open_snapshot_file(workdir);
    __isula_auto_close int reader = -1;
    struct stat st;

    if (writer < 0 || copy_layer_data(src, writer, size) != 0 || fstat(writer, &st) != 0) {
        return -1;
    }
    if (st.st_size != size) {
        errno = EIO;
        return -1;
    }
    if (fchmod(writer, S_IRUSR) != 0 || layer_fd_path(writer, fd_path, len) != 0) {
        return -1;
    }
    reader = open(fd_path, O_RDONLY | O_CLOEXEC);
    if (reader < 0 || close(isula_transfer_fd(writer)) != 0 || layer_fd_path(reader, fd_path, len) != 0) {
        return -1;
    }
    return isula_transfer_fd(reader);
}

static int open_layer_file(const char *path, struct stat *st)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int saved_errno = errno;
        SYSERROR("Failed to open layer file %s", path);
        isulad_try_set_error_message("Failed to open layer file %s: %s", path, strerror(saved_errno));
        return -1;
    }
    if (fstat(fd, st) != 0) {
        int saved_errno = errno;
        SYSERROR("Failed to stat layer file %s", path);
        isulad_try_set_error_message("Failed to stat layer file %s: %s", path, strerror(saved_errno));
        goto fail;
    }
    if (!S_ISREG(st->st_mode)) {
        ERROR("Layer data file:%s is not a regular file", path);
        isulad_try_set_error_message("%s is not a regular file", path);
        goto fail;
    }
    return fd;

fail:
    close(fd);
    return -1;
}

static int verify_layer_digest(const char *fd_path, const char *path, const char *expected,
                               const char *blob_digest, bool *is_gzip)
{
    bool gzip = false;
    __isula_auto_free char *computed = NULL;
    const char *actual = blob_digest;

    errno = 0;
    if (util_gzip_compressed(fd_path, &gzip) != 0) {
        int saved_errno = errno;
        ERROR("Failed to detect compression for layer %s", path);
        if (saved_errno == EMFILE || saved_errno == ENFILE) {
            isulad_try_set_error_message("Failed to read layer %s: %s", path, strerror(saved_errno));
        } else {
            isulad_try_set_error_message("Failed to detect compression for layer %s", path);
        }
        return -1;
    }
    // For gzip, the stored blob digest and the uncompressed DiffID are different.
    if (gzip || blob_digest == NULL) {
        computed = gzip ? sha256_full_gzip_digest(fd_path) : sha256_full_file_digest(fd_path);
        actual = computed;
    }
    if (actual == NULL) {
        ERROR("Failed to calculate DiffID for layer %s", path);
        isulad_try_set_error_message("Failed to calculate DiffID for layer %s", path);
        return -1;
    }
    if (strcmp(actual, expected) != 0) {
        ERROR("Invalid DiffID for layer %s: expected %s, got %s", path, expected, actual);
        isulad_try_set_error_message("Invalid DiffID for layer %s: expected %s, got %s", path, expected, actual);
        return -1;
    }
    if (is_gzip != NULL) {
        *is_gzip = gzip;
    }
    return 0;
}

static int preflight_layer(load_layer_blob_t *layer, const char *conf_diff_id, bool first_missing)
{
    char fd_path[LAYER_FD_PATH_SIZE] = { 0 };
    struct stat st;
    __isula_auto_close int fd = -1;

    if (layer == NULL || conf_diff_id == NULL) {
        ERROR("Invalid input param");
        return -1;
    }
    fd = open_layer_file(layer->fpath, &st);
    if (fd < 0) {
        return -1;
    }
    // The first missing layer is verified from its snapshot before the first
    // storage write. Only later layers need a separate up-front digest pass.
    if (!first_missing) {
        if (layer_fd_path(fd, fd_path, sizeof(fd_path)) != 0) {
            isulad_try_set_error_message("Failed to build fd path for layer %s", layer->fpath);
            return -1;
        }
        if (verify_layer_digest(fd_path, layer->fpath, conf_diff_id, NULL, NULL) != 0) {
            return -1;
        }
    }
    layer->device = st.st_dev;
    layer->inode = st.st_ino;
    layer->size = st.st_size;
    layer->diff_id = util_strdup_s(conf_diff_id);
    return 0;
}

static int registry_layer_from_tarball(const load_layer_blob_t *layer, const char *id, const char *parent,
                                       const char *workdir, oci_image_content_descriptor *descriptor)
{
    int ret = -1;
    int fd;
    int snapshot;
    bool gzip = false;
    __isula_auto_free char *blob_digest = NULL;
    char fd_path[LAYER_FD_PATH_SIZE] = { 0 };
    struct stat st;
    storage_layer_create_opts_t copts = { 0 };

    if (layer == NULL || id == NULL || descriptor == NULL) {
        ERROR("Invalid input params");
        return -1;
    }

    fd = open_layer_file(layer->fpath, &st);
    if (fd < 0) {
        return -1;
    }
    if (st.st_dev != layer->device || st.st_ino != layer->inode || st.st_size != layer->size) {
        ERROR("Layer file changed before registration: %s", layer->fpath);
        isulad_try_set_error_message("Layer file changed before registration: %s", layer->fpath);
        goto out;
    }
    snapshot = snapshot_layer(fd, st.st_size, workdir, fd_path, sizeof(fd_path));
    if (snapshot < 0) {
        int saved_errno = errno;
        SYSERROR("Failed to snapshot layer %s", layer->fpath);
        isulad_try_set_error_message("Failed to snapshot layer %s: %s", layer->fpath, strerror(saved_errno));
        goto out;
    }
    close(fd);
    fd = snapshot;
    // Both digests and the storage reader use the same read-only snapshot.
    blob_digest = sha256_full_file_digest(fd_path);
    if (blob_digest == NULL) {
        ERROR("Failed to calculate blob digest for layer %s", layer->fpath);
        isulad_try_set_error_message("Failed to calculate blob digest for layer %s", layer->fpath);
        goto out;
    }
    if (verify_layer_digest(fd_path, layer->fpath, layer->diff_id, blob_digest, &gzip) != 0) {
        goto out;
    }

    copts.parent = parent;
    copts.uncompress_digest = layer->diff_id;
    copts.compressed_digest = blob_digest;
    copts.writable = false;
    copts.layer_data_path = fd_path;

    if (storage_layer_create(id, &copts) != 0) {
        ERROR("create layer %s failed, parent %s, file %s", id, parent, layer->fpath);
        isulad_try_set_error_message("Failed to register layer %s", id);
        goto out;
    }
    descriptor->digest = isula_transfer_ptr(blob_digest);
    descriptor->media_type = util_strdup_s(gzip ? MediaTypeDockerSchema2LayerGzip : MediaTypeDockerSchema2Layer);
    descriptor->size = layer->size;
    ret = 0;

out:
    close(fd);
    return ret;
}

static int oci_load_register_layers(load_image_t *desc, const char *workdir)
{
    int ret = 0;
    size_t i = 0;
    char *id = NULL;
    char *parent = NULL;

    if (desc == NULL) {
        ERROR("Invalid NULL pointer");
        return -1;
    }

    if (desc->layers_len == 0) {
        ERROR("No layer found failed");
        return -1;
    }

    for (i = 0; i < desc->layers_len; i++) {
        id = oci_image_id_from_digest(desc->layers[i]->chain_id);
        if (id == NULL) {
            ERROR("layer %zu have NULL digest for image %s", i, desc->im_id);
            ret = -1;
            goto out;
        }

        if (desc->layers[i]->alread_exist) {
            DEBUG("Layer:%s is already exist in storage, no need to registry", desc->layers[i]->fpath);
            parent = id;
            continue;
        }

        if (registry_layer_from_tarball(desc->layers[i], id, parent, workdir, desc->manifest->layers[i]) != 0) {
            ERROR("Registry layer:%s from local tarball failed", desc->layers[i]->fpath);
            ret = -1;
            goto out;
        }

        if (replace_layer_hold(&desc->registered_top, id) != 0) {
            ret = -1;
            goto out;
        }

        parent = id;
    }

out:
    return ret;
}

static int oci_load_set_image_name(const char *img_id, const char *img_name)
{
    int ret = 0;
    char *normalized_name = NULL;

    if (img_id == NULL || img_name == NULL) {
        ERROR("Invalid input arguments, image id or name is null, cannot set image name");
        return -1;
    }

    normalized_name = oci_normalize_image_name(img_name);
    if (normalized_name == NULL) {
        ret = -1;
        ERROR("Failed to normalized name %s", img_name);
        goto out;
    }

    if (storage_img_add_name(img_id, normalized_name) != 0) {
        ret = -1;
        ERROR("add image name failed");
    }

out:
    UTIL_FREE_AND_SET_NULL(normalized_name);
    return ret;
}

static int check_time_valid(oci_image_spec *conf)
{
    size_t i = 0;

    if (!oci_valid_time(conf->created)) {
        ERROR("Invalid created time %s", conf->created);
        return -1;
    }

    for (i = 0; i < conf->history_len; i++) {
        if (!oci_valid_time(conf->history[i]->created)) {
            ERROR("Invalid history created time %s", conf->history[i]->created);
            return -1;
        }
    }

    return 0;
}

static int oci_load_create_image(load_image_t *desc, const char *dst_tag, bool *created)
{
    int ret = 0;
    size_t i = 0;
    size_t top_layer_index = 0;
    struct storage_img_create_options opts = { 0 };
    char *top_layer_id = NULL;
    char *pre_top_layer = NULL;

    if (desc == NULL || desc->im_id == NULL || created == NULL) {
        ERROR("Invalid NULL pointer");
        return -1;
    }

    top_layer_index = desc->layers_len - 1;
    opts.create_time = &desc->create_time;
    opts.digest = desc->manifest_digest;
    top_layer_id = oci_image_id_from_digest(desc->layers[top_layer_index]->chain_id);
    if (top_layer_id == NULL) {
        ERROR("NULL top layer id found for image %s", desc->im_id);
        ret = -1;
        goto out;
    }

    // Only an image created by this load can be deleted during rollback.
    *created = storage_img_create(desc->im_id, top_layer_id, NULL, &opts) == 0;
    if (!*created) {
        pre_top_layer = storage_get_img_top_layer(desc->im_id);
        if (pre_top_layer == NULL) {
            ERROR("create image %s failed", desc->im_id);
            ret = -1;
            goto out;
        }

        if (strcmp(pre_top_layer, top_layer_id) != 0) {
            ERROR("error load image, image id %s exist, but top layer doesn't match. local %s, load %s", desc->im_id,
                  pre_top_layer, top_layer_id);
            ret = -1;
            goto out;
        }
    }

    if (dst_tag != NULL) {
        if (oci_load_set_image_name(desc->im_id, dst_tag) != 0) {
            ERROR("Failed to set image:%s name by using tag:%s", desc->im_id, dst_tag);
            ret = -1;
            goto out;
        }
    } else {
        for (; i < desc->repo_tags_len; i++) {
            if (oci_load_set_image_name(desc->im_id, desc->repo_tags[i]) != 0) {
                ERROR("Failed to set image:%s name by using tag:%s", desc->im_id, desc->repo_tags[i]);
                ret = -1;
                goto out;
            }
        }
    }

out:
    free(pre_top_layer);
    return ret;
}

static int oci_load_set_manifest(const oci_image_manifest *m, char *image_id)
{
    int ret = 0;
    char *manifest_str = NULL;
    parser_error err = NULL;

    if (m == NULL || image_id == NULL) {
        ERROR("Invalid NULL pointer");
        return -1;
    }

    manifest_str = oci_image_manifest_generate_json(m, NULL, &err);
    if (manifest_str == NULL) {
        ERROR("Generate image %s manifest json err:%s", image_id, err);
        ret = -1;
        goto out;
    }

    if (storage_img_set_big_data(image_id, MANIFEST_BIG_DATA_KEY, manifest_str) != 0) {
        ERROR("set big data failed");
        ret = -1;
    }

out:
    free(err);
    free(manifest_str);
    return ret;
}

static char *read_verified_config(const load_image_t *desc)
{
    __isula_auto_free char *config = util_read_text_file(desc->config_fpath);
    __isula_auto_free char *digest = NULL;

    if (config == NULL) {
        ERROR("Failed to read config for image %s", desc->im_id);
        return NULL;
    }

    digest = sha256_full_digest_str(config);
    if (digest == NULL) {
        ERROR("Failed to calculate config digest for image %s", desc->im_id);
        return NULL;
    }
    if (strcmp(digest, desc->im_digest) != 0) {
        ERROR("Config content of image %s no longer matches its digest", desc->im_id);
        isulad_try_set_error_message("Config digest mismatch for image %s", desc->im_id);
        return NULL;
    }

    return isula_transfer_ptr(config);
}

static int oci_load_set_loaded_time(char *image_id)
{
    int ret = 0;
    types_timestamp_t now = { 0 };

    if (!util_get_now_time_stamp(&now)) {
        ret = -1;
        ERROR("get now time stamp failed");
        goto out;
    }

    if (storage_img_set_loaded_time(image_id, &now) != 0) {
        ERROR("set loaded time failed");
        ret = -1;
    }

out:
    return ret;
}

static int oci_load_register_image(load_image_t *desc, const char *dst_tag, const char *workdir)
{
    int ret = 0;
    bool image_created = false;
    __isula_auto_free char *config = NULL;

    if (desc == NULL || desc->im_id == NULL) {
        ERROR("Invalid NULL pointer");
        return -1;
    }

    // Check before registering layers or tagging images, then store these exact bytes.
    config = read_verified_config(desc);
    if (config == NULL) {
        isulad_try_set_error_message("Failed to verify config for image %s", desc->im_id);
        return -1;
    }

    if (oci_load_register_layers(desc, workdir) != 0) {
        ERROR("registry layers failed");
        ret = -1;
        goto out;
    }

    if (oci_load_create_image(desc, dst_tag, &image_created) != 0) {
        ERROR("create image failed");
        ret = -1;
        goto out;
    }

    if (storage_img_set_big_data(desc->im_id, desc->im_digest, config) != 0) {
        ERROR("set image config failed");
        ret = -1;
        goto out;
    }

    if (oci_load_set_manifest(desc->manifest, desc->im_id) != 0) {
        ERROR("set manifest failed");
        ret = -1;
        goto out;
    }

    if (oci_load_set_loaded_time(desc->im_id) != 0) {
        ERROR("set loaded time failed");
        ret = -1;
        goto out;
    }

    if (storage_img_set_image_size(desc->im_id) != 0) {
        ERROR("set image size failed for %s failed", desc->im_id);
        ret = -1;
    }

out:
    if (ret != 0 && image_created) {
        if (storage_img_delete(desc->im_id, true)) {
            ERROR("delete image %s failed", desc->im_id);
        }
    }
    return ret;
}

static int oci_load_set_layers_info(load_image_t *im, const image_manifest_items_element *manifest, const char *dstdir)
{
    int ret = 0;
    size_t i = 0;
    oci_image_spec *conf = NULL;
    char *parent_chain_id_sha256 = "";
    char *id = NULL;
    // Reuse a contiguous prefix so a concurrent creation cannot replace the
    // hold on our parent after the first missing layer.
    bool can_reuse = true;

    if (im == NULL || manifest == NULL || dstdir == NULL) {
        ERROR("Invalid input params image or manifest is null");
        return -1;
    }

    im->layers = util_smart_calloc_s(sizeof(load_layer_blob_t *), manifest->layers_len);
    if (im->layers == NULL) {
        ERROR("Calloc memory failed");
        isulad_try_set_error_message("Failed to allocate image layers");
        ret = -1;
        goto out;
    }
    im->layers_len = manifest->layers_len;

    conf = load_image_config(im->config_fpath);
    if (conf == NULL || conf->rootfs == NULL) {
        ERROR("Load image config file %s failed", im->config_fpath);
        ret = -1;
        goto out;
    }

    // Save the creation time from the same config used for layer metadata.
    if (conf->created == NULL || check_time_valid(conf) != 0) {
        ERROR("Invalid creation time for image %s", im->im_id);
        ret = -1;
        goto out;
    }
    im->create_time = util_to_timestamp_from_str(conf->created);

    if (conf->rootfs->diff_ids_len != im->layers_len) {
        ERROR("Invalid manifest, layers length mismatch: expected %zu, got %zu", im->layers_len,
              conf->rootfs->diff_ids_len);
        ret = -1;
        goto out;
    }

    for (; i < conf->rootfs->diff_ids_len; i++) {
        char *fpath = NULL;
        char cleanpath[PATH_MAX] = { 0 };

        im->layers[i] = util_common_calloc_s(sizeof(load_layer_blob_t));
        if (im->layers[i] == NULL) {
            ERROR("Out of memory");
            ret = -1;
            goto out;
        }

        fpath = util_path_join(dstdir, manifest->layers[i]);
        if (fpath == NULL) {
            ERROR("Failed to join path");
            ret = -1;
            goto out;
        }

        if (util_clean_path(fpath, cleanpath, sizeof(cleanpath)) == NULL) {
            ERROR("Failed to clean path for %s", fpath);
            free(fpath);
            ret = -1;
            goto out;
        }

        free(fpath);

        // verify whether the prefix of the path is dstdir to prevent illegal directories
        if (strncmp(cleanpath, dstdir, strlen(dstdir)) != 0) {
            ERROR("Illegal directory: %s", cleanpath);
            ret = -1;
            goto out;
        }

        im->layers[i]->fpath = util_strdup_s(cleanpath);

        // The format is sha256:xxx
        im->layers[i]->chain_id = oci_load_calc_chain_id(parent_chain_id_sha256, conf->rootfs->diff_ids[i]);
        if (im->layers[i]->chain_id == NULL) {
            ERROR("calc chain id failed, diff id %s, parent chain id %s", conf->rootfs->diff_ids[i],
                  parent_chain_id_sha256);
            ret = -1;
            goto out;
        }
        parent_chain_id_sha256 = im->layers[i]->chain_id;

        id = oci_image_id_from_digest(im->layers[i]->chain_id);
        if (id == NULL) {
            ERROR("Wipe out sha256 prefix failed from layer with chain id : %s", im->layers[i]->chain_id);
            ret = -1;
            goto out;
        }

        if (can_reuse && storage_inc_hold_refs(id) == 0) {
            if (replace_layer_hold(&im->reused_parent, id) != 0) {
                ret = -1;
                goto out;
            }

            im->layers[i]->diff_id = util_strdup_s(conf->rootfs->diff_ids[i]);
            if (im->layers[i]->diff_id == NULL) {
                ERROR("Dup layer diff id:%s from conf failed", conf->rootfs->diff_ids[i]);
                ret = -1;
                goto out;
            }
            im->layers[i]->alread_exist = true;
            continue;
        }

        if (preflight_layer(im->layers[i], conf->rootfs->diff_ids[i], can_reuse) != 0) {
            ERROR("Preflight failed for layer %zu", i);
            ret = -1;
            goto out;
        }
        can_reuse = false;
    }

out:
    free_oci_image_spec(conf);
    return ret;
}

static load_image_t *oci_load_process_manifest(const image_manifest_items_element *manifest, const char *dstdir)
{
    int ret = 0;
    char *config_fpath = NULL;
    char cleanpath[PATH_MAX] = { 0 };
    char *image_digest = NULL;
    char *image_id = NULL;
    int config_fd = -1;
    int nret = 0;
    char config_fdpath[PATH_MAX] = { 0 };
    struct stat config_st;
    load_image_t *im = NULL;

    im = util_common_calloc_s(sizeof(load_image_t));
    if (im == NULL) {
        ret = -1;
        ERROR("Out of memory");
        goto out;
    }
    im->config_fd = -1;

    config_fpath = util_path_join(dstdir, manifest->config);
    if (config_fpath == NULL) {
        ret = -1;
        ERROR("Path:%s join failed", manifest->config);
        goto out;
    }

    if (util_clean_path(config_fpath, cleanpath, sizeof(cleanpath)) == NULL) {
        ret = -1;
        ERROR("Failed to clean path for %s", config_fpath);
        goto out;
    }

    if (strncmp(cleanpath, dstdir, strlen(dstdir)) != 0) {
        ret = -1;
        ERROR("Illegal directory: %s", cleanpath);
        goto out;
    }

    // pin the config through a single O_NOFOLLOW descriptor: the digest and
    // every later read of the config (through config_fdpath) hit the same
    // inode, so the file cannot be swapped by path between digesting and
    // storage
    config_fd = open(cleanpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (config_fd < 0 || fstat(config_fd, &config_st) != 0 || !S_ISREG(config_st.st_mode)) {
        ret = -1;
        ERROR("Failed to open image config file %s safely", manifest->config);
        goto out;
    }
    nret = snprintf(config_fdpath, sizeof(config_fdpath), "/proc/self/fd/%d", config_fd);
    if (nret < 0 || (size_t)nret >= sizeof(config_fdpath)) {
        ret = -1;
        ERROR("Failed to build fd path of image config %s", manifest->config);
        goto out;
    }

    image_digest = sha256_full_file_digest(config_fdpath);
    if (image_digest == NULL) {
        ret = -1;
        ERROR("Calc image config file %s digest err", manifest->config);
        goto out;
    }

    // call util_valid_digest to ensure digest is valid, so image id is valid
    image_id = oci_image_id_from_digest(image_digest);
    if (image_id == NULL) {
        ret = -1;
        ERROR("Remove sha256 prefix error from image digest %s", image_digest);
        goto out;
    }

    im->im_id = util_strdup_s(image_id);
    im->im_digest = util_strdup_s(image_digest);
    im->config_fpath = util_strdup_s(config_fdpath);
    im->config_fd = config_fd;
    config_fd = -1;
    im->repo_tags_len = manifest->repo_tags_len;
    im->repo_tags = manifest->repo_tags_len == 0 ? NULL : str_array_copy(manifest->repo_tags, manifest->repo_tags_len);

    if (oci_load_set_layers_info(im, manifest, dstdir) != 0) {
        ret = -1;
        ERROR("Image load set layers info err");
        goto out;
    }

out:
    if (config_fd >= 0) {
        close(config_fd);
        config_fd = -1;
    }
    free(config_fpath);
    free(image_digest);
    if (ret != 0) {
        do_free_load_image(im, true);
        return NULL;
    }
    return im;
}

// Older layer records lack compressed_size. A full archive can supply it only
// when the blob matches. Incremental archives may omit the reused file entirely.
static int64_t legacy_blob_size(const char *path, const char *digest)
{
    __isula_auto_close int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    char fd_path[LAYER_FD_PATH_SIZE] = { 0 };
    struct stat st;

    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        layer_fd_path(fd, fd_path, sizeof(fd_path)) != 0 || !sha256_valid_digest_file(fd_path, digest)) {
        return 0;
    }
    return st.st_size;
}

static int set_reused_layer_descriptor(const load_layer_blob_t *layer, oci_image_content_descriptor *descriptor)
{
    const char *id = oci_image_id_from_digest(layer->chain_id);
    struct layer *stored = NULL;
    const char *digest = NULL;
    bool gzip = false;

    if (id == NULL) {
        return -1;
    }
    stored = storage_layer_get(id);
    if (stored == NULL || stored->compress_size < 0) {
        ERROR("Failed to get metadata for stored layer %s", id);
        free_layer(stored);
        return -1;
    }

    // For tar and gzip layers a plain blob has the same digest as the DiffID.
    if (stored->compressed_digest != NULL && util_valid_digest(stored->compressed_digest)) {
        digest = stored->compressed_digest;
        descriptor->size = stored->compress_size;
    } else {
        // A stored size without its blob digest may describe a different encoding.
        digest = layer->diff_id;
        descriptor->size = 0;
    }
    gzip = strcmp(digest, layer->diff_id) != 0;
    descriptor->digest = util_strdup_s(digest);
    descriptor->media_type = util_strdup_s(gzip ? MediaTypeDockerSchema2LayerGzip : MediaTypeDockerSchema2Layer);
    free_layer(stored);
    if (descriptor->size == 0) {
        descriptor->size = legacy_blob_size(layer->fpath, descriptor->digest);
    }
    return 0;
}

static int oci_load_set_manifest_info(load_image_t *im)
{
    int ret = 0;
    size_t i = 0;
    int64_t size = 0;

    if (im == NULL) {
        ERROR("Invalid input image ptr");
        return -1;
    }

    im->manifest = util_common_calloc_s(sizeof(oci_image_manifest));
    if (im->manifest == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    im->manifest->schema_version = OCI_SCHEMA_VERSION;
    im->manifest->layers = util_smart_calloc_s(sizeof(oci_image_content_descriptor *), im->layers_len);
    if (im->manifest->layers == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }

    im->manifest->layers_len = im->layers_len;
    im->manifest->config = util_common_calloc_s(sizeof(oci_image_content_descriptor));
    if (im->manifest->config == NULL) {
        ERROR("Out of memory");
        ret = -1;
        goto out;
    }

    im->manifest->config->media_type = util_strdup_s(MediaTypeDockerSchema2Config);
    im->manifest->config->digest = util_strdup_s(im->im_digest);

    size = util_file_size(im->config_fpath);
    if (size < 0) {
        ERROR("Calc image config file %s size err", im->config_fpath);
        ret = -1;
        goto out;
    }

    im->manifest->config->size = size;

    for (; i < im->layers_len; i++) {
        im->manifest->layers[i] = util_common_calloc_s(sizeof(oci_image_content_descriptor));
        if (im->manifest->layers[i] == NULL) {
            ret = -1;
            ERROR("Out of memory");
            goto out;
        }

        // New descriptors are completed from the verified snapshots during registration.
        if (im->layers[i]->alread_exist && set_reused_layer_descriptor(im->layers[i], im->manifest->layers[i]) != 0) {
            ret = -1;
            goto out;
        }
    }

out:
    if (ret != 0) {
        free_oci_image_manifest(im->manifest);
        im->manifest = NULL;
    }
    return ret;
}

static size_t oci_tag_count(image_manifest_items_element **manifest, size_t manifest_len)
{
    size_t cnt_tags = 0;
    size_t i = 0;

    for (; i < manifest_len; i++) {
        cnt_tags += manifest[i]->repo_tags_len;
    }

    return cnt_tags;
}

static bool oci_valid_repo_tags(image_manifest_items_element **manifest, size_t manifest_len)
{
    size_t i = 0;
    size_t j = 0;
    bool res = true;

    for (i = 0; i < manifest_len; i++) {
        for (j = 0; j < manifest[i]->repo_tags_len; j++) {
            if (!util_valid_image_name(manifest[i]->repo_tags[j])) {
                ERROR("Invalid image name %s", manifest[i]->repo_tags[j]);
                res = false;
                goto out;
            }
        }
    }

out:
    return res;
}

static bool oci_check_load_tags(image_manifest_items_element **manifest, size_t manifest_len, const char *dst_tag)
{
    size_t repo_tag_cnt = 0;
    bool res = true;

    repo_tag_cnt = oci_tag_count(manifest, manifest_len);
    if (dst_tag != NULL) {
        if (repo_tag_cnt > 1 || manifest_len > 1) {
            res = false;
            ERROR("Can not use --tag option because more than one image found in tar archive");
            isulad_try_set_error_message("Can not use --tag option because more than one image found in tar archive");
            goto out;
        }

        if (!util_valid_image_name(dst_tag)) {
            res = false;
            ERROR("Invalid image name %s", dst_tag);
            isulad_try_set_error_message("Invalid image name:%s", dst_tag);
            goto out;
        }
    } else if (!oci_valid_repo_tags(manifest, manifest_len)) {
        // Valid manifest RepoTags value
        res = false;
        ERROR("Contain invalid image name in tar archive");
        isulad_try_set_error_message("Contain invalid image name in tar archive");
    }

out:
    return res;
}

static char *oci_load_path_create()
{
    int ret = 0;
    int nret = 0;
    char *image_tmp_path = NULL;
    char tmp_dir[PATH_MAX] = { 0 };
    struct oci_image_module_data *oci_image_data = NULL;

    oci_image_data = get_oci_image_data();
    ret = makesure_isulad_tmpdir_perm_right(oci_image_data->root_dir);
    if (ret != 0) {
        ERROR("failed to make sure permission of image tmp work dir");
        goto out;
    }

    image_tmp_path = oci_get_isulad_tmpdir(oci_image_data->root_dir);
    if (image_tmp_path == NULL) {
        ERROR("failed to get image tmp work dir");
        ret = -1;
        goto out;
    }

    nret = snprintf(tmp_dir, PATH_MAX, "%s/%sXXXXXX", image_tmp_path, LOAD_TMPDIR_PREFIX);
    if (nret < 0 || (size_t)nret >= sizeof(tmp_dir)) {
        ERROR("Path is too long");
        ret = -1;
        goto out;
    }

    if (mkdtemp(tmp_dir) == NULL) {
        SYSERROR("make temporary dir failed");
        isulad_try_set_error_message("make temporary dir failed");
        ret = -1;
        goto out;
    }

out:
    free(image_tmp_path);
    return ret == 0 ? util_strdup_s(tmp_dir) : NULL;
}

/*
 * Recursively check the unpacked directory tree using dirfd-relative operations:
 * only plain files and sub-directories are allowed. Symlinks are rejected
 * because the manifest/config/layer paths are later opened by the parent
 * process following symlinks, which would allow a malicious image tarball to
 * make the daemon import arbitrary host files as image layers. Other special
 * file types (fifo, socket, device) are rejected as well since they are never
 * valid in a docker-save tarball and would make the later by-path reads block
 * or misbehave. This is only done for the top level load tree: symlinks
 * inside image layers are legitimate and are unpacked by graphdrivers.
 */
static int check_unpack_tree(int dirfd, int depth);

static int check_unpack_entry(int dirfd, const char *name, int depth)
{
    struct stat stbuf;
    int subfd;

    if (fstatat(dirfd, name, &stbuf, AT_SYMLINK_NOFOLLOW) != 0) {
        SYSERROR("Failed to stat unpacked entry %s", name);
        return -1;
    }

    if (S_ISLNK(stbuf.st_mode)) {
        ERROR("Unpacked entry %s is a symlink, which is not allowed in image tarball", name);
        return -1;
    }

    if (S_ISDIR(stbuf.st_mode)) {
        subfd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (subfd < 0) {
            SYSERROR("Failed to open unpacked subdirectory %s", name);
            return -1;
        }
        return check_unpack_tree(subfd, depth + 1);
    }

    if (!S_ISREG(stbuf.st_mode)) {
        ERROR("Unpacked entry %s is not a regular file or directory, which is not allowed in image tarball", name);
        return -1;
    }

    return 0;
}

static int check_unpack_tree(int dirfd, int depth)
{
    struct dirent *ent = NULL;
    DIR *dir = NULL;
    int ret = 0;

    if (depth > LOAD_UNPACK_MAX_DEPTH) {
        ERROR("Unpacked tree too deep, max depth is %d", LOAD_UNPACK_MAX_DEPTH);
        // dirfd is owned by this function: it must be closed on every early return
        // before fdopendir() takes the ownership
        close(dirfd);
        return -1;
    }

    dir = fdopendir(dirfd);
    if (dir == NULL) {
        SYSERROR("Failed to open directory fd %d", dirfd);
        close(dirfd);
        return -1;
    }

    errno = 0;
    ent = readdir(dir);
    while (ent != NULL) {
        if (strcmp(ent->d_name, ".") != 0 && strcmp(ent->d_name, "..") != 0 &&
            (ret = check_unpack_entry(dirfd, ent->d_name, depth)) != 0) {
            break;
        }
        errno = 0;
        ent = readdir(dir);
    }

    // readdir() returned NULL before the end of the directory: a read error occurred
    if (ret == 0 && ent == NULL && errno != 0) {
        SYSERROR("Failed to read unpacked directory fd %d", dirfd);
        ret = -1;
    }

    if (closedir(dir) != 0) {
        SYSERROR("Failed to close directory fd %d", dirfd);
    }
    return ret;
}

static int oci_load_check_unpack_tree(const char *dstdir)
{
    int dirfd = -1;

    dirfd = open(dstdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) {
        SYSERROR("Failed to open unpacked directory %s", dstdir);
        return -1;
    }

    return check_unpack_tree(dirfd, 0);
}

int oci_do_load(const im_load_request *request)
{
    int ret = 0;
    size_t i = 0;
    struct archive_options options = { 0 };
    struct io_read_wrapper reader = { 0 };
    char *manifest_fpath = NULL;
    image_manifest_items_element **manifest = NULL;
    size_t manifest_len = 0;
    load_image_t *im = NULL;
    char *digest = NULL;
    int manifest_fd = -1;
    int manifest_nret = 0;
    char manifest_fdpath[PATH_MAX] = { 0 };
    struct stat manifest_st;
    char *workdir = NULL;
    char *dstdir = NULL;
    char *err = NULL;
    char *root_dir = NULL;

    if (request == NULL || request->file == NULL) {
        ERROR("Invalid input arguments, cannot load image");
        return -1;
    }

    // The private staging area and unpacked data share a filesystem and a cleanup scope.
    workdir = oci_load_path_create();
    if (workdir == NULL) {
        ERROR("Failed to create load directory");
        ret = -1;
        goto out;
    }
    dstdir = util_path_join(workdir, "unpacked");
    if (dstdir == NULL || mkdir(dstdir, TEMP_DIRECTORY_MODE) != 0) {
        SYSERROR("Failed to create unpack directory in %s", workdir);
        isulad_try_set_error_message("Failed to create unpack directory in %s", workdir);
        ret = -1;
        goto out;
    }

    if (file_read_wrapper(request->file, &reader) != 0) {
        ERROR("Failed to fill layer read wrapper");
        isulad_try_set_error_message("Failed to fill layer read wrapper");
        ret = -1;
        goto out;
    }

    root_dir = conf_get_isulad_rootdir();
    if (root_dir == NULL) {
        ERROR("Failed to get isulad rootdir");
        isulad_try_set_error_message("Failed to get isulad rootdir");
        ret = -1;
        goto out;
    }

    options.whiteout_format = NONE_WHITEOUT_FORMATE;
    if (archive_unpack(&reader, dstdir, &options, root_dir, &err) != 0) {
        ERROR("Failed to unpack to %s: %s", dstdir, err);
        isulad_try_set_error_message("Failed to unpack to %s: %s", dstdir, err);
        ret = -1;
        goto out;
    }

    // reject symlink/special entries in the unpacked top-level tree, so the
    // later by-path reads of manifest/config/layer cannot follow symlinks
    // out of the load directory or get stuck on special files
    if (oci_load_check_unpack_tree(dstdir) != 0) {
        ERROR("Failed to validate unpacked tree of %s", dstdir);
        isulad_try_set_error_message("Invalid image tarball: failed to validate unpacked tree");
        ret = -1;
        goto out;
    }

    manifest_fpath = util_path_join(dstdir, "manifest.json");
    if (manifest_fpath == NULL) {
        ERROR("Failed to join manifest.json path:%s", dstdir);
        isulad_try_set_error_message("Failed to join manifest.json path:%s", dstdir);
        ret = -1;
        goto out;
    }

    // pin manifest.json the same way as the config files: parse and digest
    // through one descriptor so the parsed content and the recorded digest
    // cannot come from two different files
    manifest_fd = open(manifest_fpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (manifest_fd < 0 || fstat(manifest_fd, &manifest_st) != 0 || !S_ISREG(manifest_st.st_mode)) {
        ERROR("Failed to open manifest.json file safely: %s", manifest_fpath);
        isulad_try_set_error_message("Failed to open manifest.json file safely");
        ret = -1;
        goto out;
    }
    manifest_nret = snprintf(manifest_fdpath, sizeof(manifest_fdpath), "/proc/self/fd/%d", manifest_fd);
    if (manifest_nret < 0 || (size_t)manifest_nret >= sizeof(manifest_fdpath)) {
        ERROR("Failed to build fd path of manifest.json");
        ret = -1;
        goto out;
    }

    manifest = load_manifest(manifest_fdpath, &manifest_len);
    if (manifest == NULL) {
        ERROR("Failed to load manifest.json file from path:%s", manifest_fpath);
        isulad_try_set_error_message("Failed to load manifest.json file from path:%s", manifest_fpath);
        ret = -1;
        goto out;
    }

    if (!oci_check_load_tags(manifest, manifest_len, request->tag)) {
        ERROR("Value of --tags or repo tags invalid");
        isulad_try_set_error_message("Value of --tags or repo tags invalid");
        ret = -1;
        goto out;
    }

    digest = sha256_full_file_digest(manifest_fdpath);
    if (digest == NULL) {
        ret = -1;
        ERROR("calculate digest failed for manifest file %s", manifest_fpath);
        isulad_try_set_error_message("calculate digest failed for manifest file %s", manifest_fpath);
        goto out;
    }

    for (; i < manifest_len; i++) {
        im = oci_load_process_manifest(manifest[i], dstdir);
        if (im == NULL) {
            ret = -1;
            isulad_try_set_error_message("process manifest failed");
            goto out;
        }

        if (oci_load_set_manifest_info(im) != 0) {
            ERROR("Image %s set manifest info err", im->im_id);
            ret = -1;
            goto out;
        }

        im->manifest_digest = util_strdup_s(digest);
        if (oci_load_register_image(im, request->tag, workdir) != 0) {
            ERROR("error register image %s to store", im->im_id);
            isulad_try_set_error_message("error register image %s to store", im->im_id);
            ret = -1;
            goto out;
        }

        do_free_load_image(im, false);
        im = NULL;
    }

out:
    if (ret != 0) {
        isulad_set_error_message("Load image %s failed: %s", request->file, g_isulad_errmsg);
    }
    if (manifest_fd >= 0) {
        close(manifest_fd);
        manifest_fd = -1;
    }
    free(manifest_fpath);
    free(digest);
    if (manifest != NULL && manifest_len > 0) {
        for (i = 0; i < manifest_len; i++) {
            free_image_manifest_items_element(manifest[i]);
        }
        free(manifest);
    }

    do_free_load_image(im, ret != 0);

    if (reader.close != NULL) {
        reader.close(reader.context, NULL);
    }

    if (workdir != NULL && util_recursive_rmdir(workdir, 0) != 0) {
        WARN("failed to remove directory %s", workdir);
    }
    free(workdir);
    free(dstdir);
    free(err);
    free(root_dir);
    return ret;
}
