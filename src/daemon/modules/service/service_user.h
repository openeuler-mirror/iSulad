/******************************************************************************
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * iSulad licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 ******************************************************************************/
#ifndef DAEMON_MODULES_SERVICE_USER_H
#define DAEMON_MODULES_SERVICE_USER_H

#include "container_api.h"
#include "isula_libutils/oci_runtime_spec.h"

#ifdef __cplusplus
extern "C" {
#endif

int service_update_process_user(const container_t *cont, oci_runtime_spec *oci_spec);

// The caller owns both outputs, including on failure.
int service_prepare_exec_user(const container_t *cont, const char *username, oci_runtime_spec **spec,
                              defs_process_user **puser);

#ifdef __cplusplus
}
#endif
#endif
