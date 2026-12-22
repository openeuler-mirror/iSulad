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
#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
#include <gtest/gtest.h>
#include "err_msg.h"
#include "mock.h"
#include "image_rootfs_handler.h"
#include "service_user.h"
#include "image_api.h"
#include "isulad_config_mock.h"
#include "specs_extend.h"
#include "specs_api.h"
#include "utils.h"
#include "utils_file.h"
#include "utils_string.h"
#include "utils_array.h"

namespace {
constexpr unsigned int UID_ROOT = 0;
constexpr unsigned int UID_APP = 100;
constexpr unsigned int GID_ROOT = 0;
constexpr unsigned int GID_APP = 20;
constexpr unsigned int GID_BEFORE = 41;
constexpr unsigned int GID_REPORTS = 42;
constexpr unsigned int GID_LARGE = 45;
constexpr unsigned int GID_AFTER = 46;
constexpr unsigned int GID_SHARED = 55;
constexpr unsigned int GID_EXPLICIT = 88;
constexpr unsigned int GID_BUILD = 199;
constexpr mode_t DIR_MODE = 0700;
constexpr mode_t FILE_MODE = 0600;
constexpr int LARGE_MEMBER_COUNT = 700;
constexpr int MEMBER_ID_BASE = 1000;
} // namespace

extern "C" {
    DECLARE_WRAPPER_V(util_fopen, FILE *, (const char *path, const char *mode));
    DEFINE_WRAPPER_V(util_fopen, FILE *, (const char *path, const char *mode), (path, mode));
}

// Inject a real open error even when the test runs with permission to read mode 000 files.
static FILE *DenyGroupOpen(const char *path, const char *mode)
{
    if (util_has_suffix(path, "/etc/group")) {
        errno = EACCES;
        return nullptr;
    }
    return __real_util_fopen(path, mode);
}

class ImageGroupsTest : public testing::Test {
protected:
    testing::NiceMock<MockIsuladConf> m_isulad_conf;
    host_config host {};
    std::string root;
    std::unique_ptr<oci_runtime_spec, decltype(&free_oci_runtime_spec)> spec { nullptr, free_oci_runtime_spec };

    void SetUp() override
    {
        MockIsuladConf_SetMock(&m_isulad_conf);
        DAEMON_CLEAR_ERRMSG();
        auto *raw_spec = static_cast<oci_runtime_spec *>(calloc(1, sizeof(oci_runtime_spec)));
        ASSERT_NE(raw_spec, nullptr);
        spec.reset(raw_spec);
        spec->oci_version = util_strdup_s("1.0.2");
        char path[] = "/tmp/isulad-groups-XXXXXX";
        ASSERT_NE(mkdtemp(path), nullptr);
        root = path;
        ASSERT_EQ(mkdir((root + "/etc").c_str(), DIR_MODE), 0);
        const char passwd[] = "root:x:0:0:Root:/root:/bin/sh\napp:x:100:20:App:/home/app:/bin/sh\n";
        const char groups[] = "main:x:20:\nreports:x:42:app\nlarge:x:200:app\nbuild:x:199:app\nshared:x:55:\n";
        ASSERT_EQ(util_write_file((root + "/etc/passwd").c_str(), passwd, sizeof(passwd) - 1, FILE_MODE), 0);
        ASSERT_EQ(util_write_file((root + "/etc/group").c_str(), groups, sizeof(groups) - 1, FILE_MODE), 0);
    }

    void TearDown() override
    {
        MOCK_CLEAR(util_fopen);
        if (!root.empty()) {
            EXPECT_EQ(util_recursive_rmdir(root.c_str(), 0), 0);
        }
        DAEMON_CLEAR_ERRMSG();
        MockIsuladConf_SetMock(nullptr);
    }

    void CheckLookupFailure(const char *name, const char *reason)
    {
        DAEMON_CLEAR_ERRMSG();
        defs_process_user user {};
        EXPECT_NE(get_user_from_image_roofs(root.c_str(), &host, name, spec->linux, &user), 0);
        free(user.additional_gids);
        ASSERT_NE(g_isulad_errmsg, nullptr);
        EXPECT_NE(strstr(g_isulad_errmsg, "/etc/group"), nullptr);
        EXPECT_NE(strstr(g_isulad_errmsg, reason), nullptr);
    }

    void CheckGroups(const char *name, unsigned int primary, const std::vector<unsigned int> &expected)
    {
        SCOPED_TRACE(name);
        auto *raw_user = static_cast<defs_process_user *>(calloc(1, sizeof(defs_process_user)));
        ASSERT_NE(raw_user, nullptr);
        std::unique_ptr<defs_process_user, decltype(&free_defs_process_user)> user(raw_user, free_defs_process_user);
        ASSERT_EQ(get_user_from_image_roofs(root.c_str(), &host, name, spec->linux, user.get()), 0);
        EXPECT_EQ(user->uid, UID_APP);
        EXPECT_EQ(user->gid, primary);
        ASSERT_EQ(user->additional_gids_len, expected.size());
        for (size_t i = 0; i < expected.size(); i++) {
            EXPECT_EQ(user->additional_gids[i], expected[i]);
        }
    }
};

TEST_F(ImageGroupsTest, DefaultGroups)
{
    CheckGroups("app", GID_APP, { GID_APP });
    CheckGroups("100", GID_APP, { GID_APP });
    CheckGroups("app:shared", GID_SHARED, { GID_SHARED });
    CheckGroups("100:55", GID_SHARED, { GID_SHARED });
    CheckGroups("app:88", GID_EXPLICIT, { GID_EXPLICIT });
}

TEST_F(ImageGroupsTest, ExplicitGroups)
{
    char reports[] = "reports";
    char numeric[] = "55";
    char duplicate[] = "42";
    char *groups[] = { reports, numeric, duplicate };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    CheckGroups("app", GID_APP, { GID_REPORTS, GID_SHARED, GID_APP });
    CheckGroups("app:shared", GID_SHARED, { GID_REPORTS, GID_SHARED });
}

TEST_F(ImageGroupsTest, MappedGroups)
{
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    CheckGroups("app", GID_APP, { GID_REPORTS, GID_BUILD, GID_APP });
    CheckGroups("100", GID_APP, { GID_REPORTS, GID_BUILD, GID_APP });
    CheckGroups("app:shared", GID_SHARED, { GID_SHARED });
}

TEST_F(ImageGroupsTest, SavedMappingSurvivesConfigChange)
{
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    ASSERT_EQ(save_oci_config("etc", root.c_str(), spec.get()), 0);
    CheckGroups("app", GID_APP, { GID_REPORTS, GID_BUILD, GID_APP });

    char changed[] = "100000:100000:150";
    host.user_remap = changed;
    ON_CALL(m_isulad_conf, ConfGetIsuladUsernsRemap())
        .WillByDefault(testing::Invoke([&changed]() { return util_strdup_s(changed); }));
    EXPECT_CALL(m_isulad_conf, ConfGetIsuladUsernsRemap()).Times(0);
    spec.reset(load_oci_config(root.c_str(), "etc"));
    ASSERT_NE(spec, nullptr);
    ASSERT_NE(spec->linux, nullptr);
    ASSERT_EQ(spec->linux->gid_mappings_len, 1U);
    ASSERT_EQ(spec->linux->gid_mappings[0]->size, 200U);
    CheckGroups("app", GID_APP, { GID_REPORTS, GID_BUILD, GID_APP });
    CheckGroups("100", GID_APP, { GID_REPORTS, GID_BUILD, GID_APP });
}

TEST_F(ImageGroupsTest, AbsentMappingStaysAbsent)
{
    char changed[] = "100000:100000:200";
    host.user_remap = changed;
    EXPECT_CALL(m_isulad_conf, ConfGetIsuladUsernsRemap()).Times(0);
    CheckGroups("app", GID_APP, { GID_APP });
}

TEST_F(ImageGroupsTest, DisjointGidMappings)
{
    parser_error err = nullptr;
    const char *json =
        R"({"ociVersion":"1.0.2","linux":{)"
        R"("uidMappings":[{"containerID":0,"hostID":100000,"size":500}],)"
        R"("gidMappings":[{"containerID":0,"hostID":100000,"size":42},)"
        R"({"containerID":199,"hostID":200000,"size":1}]}})";
    spec.reset(oci_runtime_spec_parse_data(json, nullptr, &err));
    EXPECT_EQ(err, nullptr);
    free(err);
    ASSERT_NE(spec, nullptr);
    CheckGroups("app", GID_APP, { GID_BUILD, GID_APP });
}

TEST_F(ImageGroupsTest, MappedExplicitAndImplicit)
{
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    char shared[] = "shared";
    char *groups[] = { shared };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    CheckGroups("app", GID_APP, { GID_REPORTS, GID_BUILD, GID_SHARED, GID_APP });
    CheckGroups("app:main", GID_APP, { GID_SHARED, GID_APP });
}

TEST_F(ImageGroupsTest, MissingExplicitGroup)
{
    char missing[] = "missing";
    char *groups[] = { missing };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    defs_process_user user {};
    EXPECT_NE(get_user_from_image_roofs(root.c_str(), &host, "app", spec->linux, &user), 0);
    free(user.additional_gids);
}

TEST_F(ImageGroupsTest, NumericGroupsWithoutGroupFile)
{
    ASSERT_EQ(unlink((root + "/etc/group").c_str()), 0);
    char numeric[] = "55";
    char *groups[] = { numeric };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    CheckGroups("app:88", GID_EXPLICIT, { GID_SHARED, GID_EXPLICIT });
}

TEST_F(ImageGroupsTest, GroupOpenDenied)
{
    MOCK_SET_V(util_fopen, DenyGroupOpen);
    CheckGroups("app", GID_APP, { GID_APP });
    CheckLookupFailure("app:88", strerror(EACCES));
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    CheckLookupFailure("app", strerror(EACCES));
}

TEST_F(ImageGroupsTest, AdditionalGroupOpenDenied)
{
    char numeric[] = "55";
    char *groups[] = { numeric };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    MOCK_SET_V(util_fopen, DenyGroupOpen);
    CheckLookupFailure("app", strerror(EACCES));
}

TEST_F(ImageGroupsTest, SkipUnusedOversizedGroupFile)
{
    ASSERT_EQ(truncate((root + "/etc/group").c_str(), REGULAR_FILE_SIZE + 1), 0);
    CheckGroups("app", GID_APP, { GID_APP });
    CheckLookupFailure("app:88", "more than");
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    CheckLookupFailure("app", "more than");
}

TEST_F(ImageGroupsTest, MappedUserWithoutGroupFile)
{
    ASSERT_EQ(unlink((root + "/etc/group").c_str()), 0);
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    CheckGroups("app", GID_APP, { GID_APP });
    CheckGroups("app:88", GID_EXPLICIT, { GID_EXPLICIT });
    EXPECT_EQ(g_isulad_errmsg, nullptr);
}

// Exercise the service and the real rootfs parser without initializing an image store.
extern "C" int im_get_user_conf(const char *, const char *basefs, host_config *hc, const char *name,
                                const oci_runtime_config_linux *config, defs_process_user *user)
{
    return get_user_from_image_roofs(basefs, hc, name, config, user);
}

class ServiceGroupsTest : public ImageGroupsTest {
protected:
    container_t cont {};
    container_config config {};
    container_config_v2_common_config common {};
    char id[8] = "etc";
    char runtime[8] = "runc";
    char app[8] = "app";
    char group[8] = "55";
    char *groups[1] = { group };
    oci_runtime_spec *loaded = nullptr;
    defs_process_user *user = nullptr;

    void SetUp() override
    {
        ImageGroupsTest::SetUp();
        ASSERT_FALSE(HasFatalFailure());
        cont.common_config = &common;
        cont.hostconfig = &host;
        cont.root_path = const_cast<char *>(root.c_str());
        cont.runtime = runtime;
        common.config = &config;
        common.id = id;
        common.base_fs = cont.root_path;
        host.group_add = groups;
        host.group_add_len = sizeof(groups) / sizeof(groups[0]);
        spec->process = static_cast<defs_process *>(calloc(1, sizeof(defs_process)));
        ASSERT_NE(spec->process, nullptr);
        spec->process->cwd = util_strdup_s("/");
        ASSERT_EQ(util_array_append(&spec->process->args, "sh"), 0);
        spec->process->args_len = 1;
    }

    void TearDown() override
    {
        free_defs_process_user(user);
        free_oci_runtime_spec(loaded);
        ImageGroupsTest::TearDown();
    }

    void StartAndSave()
    {
        ASSERT_EQ(service_update_process_user(&cont, spec.get()), 0);
        ASSERT_EQ(save_oci_config(id, cont.root_path, spec.get()), 0);
    }

    void CheckExec(const char *name, unsigned int uid, unsigned int gid, const std::vector<unsigned int> &expected)
    {
        ASSERT_EQ(service_prepare_exec_user(&cont, name, &loaded, &user), 0);
        ASSERT_NE(user, nullptr);
        EXPECT_EQ(user->uid, uid);
        EXPECT_EQ(user->gid, gid);
        ASSERT_EQ(user->additional_gids_len, expected.size());
        for (size_t i = 0; i < expected.size(); ++i) {
            EXPECT_EQ(user->additional_gids[i], expected[i]);
        }
    }
};

TEST_F(ServiceGroupsTest, DefaultExecKeepsStartGroups)
{
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    ASSERT_EQ(spec->process->user->additional_gids_len, 2U);
    EXPECT_EQ(spec->process->user->additional_gids[0], GID_SHARED);
    EXPECT_EQ(spec->process->user->additional_gids[1], GID_ROOT);
    CheckExec(nullptr, UID_ROOT, GID_ROOT, { GID_SHARED, GID_ROOT });
}

TEST_F(ServiceGroupsTest, InheritedUserUsesSavedMapping)
{
    config.user = app;
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    char changed[] = "100000:100000:150";
    host.user_remap = changed;
    EXPECT_CALL(m_isulad_conf, ConfGetIsuladUsernsRemap()).Times(0);
    CheckExec(nullptr, UID_APP, GID_APP, { GID_REPORTS, GID_BUILD, GID_SHARED, GID_APP });
}

TEST_F(ServiceGroupsTest, RequestedUserOverridesContainerUser)
{
    config.user = app;
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    CheckExec("root", UID_ROOT, GID_ROOT, { GID_SHARED, GID_ROOT });
}

TEST_F(ServiceGroupsTest, MissingConfig)
{
    EXPECT_NE(service_prepare_exec_user(&cont, nullptr, &loaded, &user), 0);
    EXPECT_EQ(user, nullptr);
    EXPECT_EQ(loaded, nullptr);
}

TEST_F(ServiceGroupsTest, LcrDefaultUser)
{
    strcpy(runtime, "lcr");
    EXPECT_EQ(service_prepare_exec_user(&cont, nullptr, &loaded, &user), 0);
    EXPECT_EQ(user, nullptr);
    EXPECT_EQ(loaded, nullptr);
}

TEST_F(ServiceGroupsTest, LcrExplicitUser)
{
    strcpy(runtime, "lcr");
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    CheckExec("app", UID_APP, GID_APP, { GID_REPORTS, GID_BUILD, GID_SHARED, GID_APP });
}

TEST_F(ServiceGroupsTest, LcrMissingConfigForNamedUser)
{
    strcpy(runtime, "lcr");
    EXPECT_NE(service_prepare_exec_user(&cont, "app", &loaded, &user), 0);
    EXPECT_EQ(user, nullptr);
    EXPECT_EQ(loaded, nullptr);
}

TEST_F(ServiceGroupsTest, DefaultExecUsesSavedIdentity)
{
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    host.group_add_len = 0;
    CheckExec(nullptr, UID_ROOT, GID_ROOT, { GID_SHARED, GID_ROOT });
}

TEST_F(ServiceGroupsTest, DefaultExecWithoutSavedUser)
{
    ASSERT_EQ(save_oci_config(id, cont.root_path, spec.get()), 0);
    CheckExec(nullptr, UID_ROOT, GID_ROOT, { GID_SHARED, GID_ROOT });
}

TEST_F(ServiceGroupsTest, LcrInheritsContainerUser)
{
    strcpy(runtime, "lcr");
    config.user = app;
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    CheckExec(nullptr, UID_APP, GID_APP, { GID_SHARED, GID_APP });
}

TEST_F(ImageGroupsTest, GroupReadError)
{
    ASSERT_EQ(unlink((root + "/etc/group").c_str()), 0);
    ASSERT_EQ(mkdir((root + "/etc/group").c_str(), DIR_MODE), 0);
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    defs_process_user user {};
    EXPECT_NE(get_user_from_image_roofs(root.c_str(), &host, "app", spec->linux, &user), 0);
    EXPECT_NE(g_isulad_errmsg, nullptr);
    free(user.additional_gids);
}

TEST_F(ImageGroupsTest, LargeMemberList)
{
    std::string line = "before:x:41:app\nlarge:x:45:";
    for (int i = 0; i < LARGE_MEMBER_COUNT; i++) {
        line += "u" + std::to_string(MEMBER_ID_BASE + i) + ",";
    }
    line += "app\nafter:x:46:app\n";
    ASSERT_EQ(util_write_file((root + "/etc/group").c_str(), line.c_str(), line.size(), FILE_MODE), 0);
    char numeric[] = "55";
    char *groups[] = { numeric };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    CheckGroups("app", GID_APP, { GID_SHARED, GID_APP });
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    CheckGroups("app", GID_APP, { GID_BEFORE, GID_LARGE, GID_AFTER, GID_SHARED, GID_APP });
}

TEST_F(ImageGroupsTest, LargeExplicitGroup)
{
    std::string line = "# comment\nlarge:x:45:" + std::string(4 * BUFSIZ, 'a') + "\nafter:x:46:app\n";
    ASSERT_EQ(util_write_file((root + "/etc/group").c_str(), line.c_str(), line.size(), FILE_MODE), 0);
    char large[] = "large";
    char after[] = "after";
    char *groups[] = { large, after };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    CheckGroups("app", GID_APP, { GID_LARGE, GID_AFTER, GID_APP });
    CheckGroups("app:large", GID_LARGE, { GID_LARGE, GID_AFTER });
}

TEST_F(ImageGroupsTest, ExplicitGroupReadError)
{
    ASSERT_EQ(unlink((root + "/etc/group").c_str()), 0);
    ASSERT_EQ(mkdir((root + "/etc/group").c_str(), DIR_MODE), 0);
    char numeric[] = "55";
    char *groups[] = { numeric };
    host.group_add = groups;
    host.group_add_len = sizeof(groups) / sizeof(groups[0]);
    defs_process_user user {};
    EXPECT_NE(get_user_from_image_roofs(root.c_str(), &host, "app", nullptr, &user), 0);
    EXPECT_NE(g_isulad_errmsg, nullptr);
    free(user.additional_gids);
}

TEST_F(ServiceGroupsTest, EmptyContainerUserUsesSavedIdentity)
{
    char empty[] = "";
    config.user = empty;
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    host.group_add_len = 0;
    CheckExec(nullptr, UID_ROOT, GID_ROOT, { GID_SHARED, GID_ROOT });
}

TEST_F(ServiceGroupsTest, EmptyRequestInheritsContainerUser)
{
    config.user = app;
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    CheckExec("", UID_APP, GID_APP, { GID_SHARED, GID_APP });
}

TEST_F(ServiceGroupsTest, LcrEmptyContainerUser)
{
    char empty[] = "";
    config.user = empty;
    strcpy(runtime, "lcr");
    EXPECT_EQ(service_prepare_exec_user(&cont, nullptr, &loaded, &user), 0);
    EXPECT_EQ(loaded, nullptr);
    EXPECT_EQ(user, nullptr);
}

TEST_F(ServiceGroupsTest, MissingProcess)
{
    free_defs_process(spec->process);
    spec->process = nullptr;
    ASSERT_EQ(save_oci_config(id, cont.root_path, spec.get()), 0);
    EXPECT_NE(service_prepare_exec_user(&cont, nullptr, &loaded, &user), 0);
    EXPECT_NE(loaded, nullptr);
    EXPECT_EQ(user, nullptr);
}

TEST_F(ImageGroupsTest, GroupBufferLimit)
{
    std::string line = "large:x:45:";
    // The file fits the size limit, but parsing also needs room for member pointers.
    line.resize(REGULAR_FILE_SIZE - 1, 'a');
    line += "\n";
    ASSERT_EQ(util_write_file((root + "/etc/group").c_str(), line.c_str(), line.size(), FILE_MODE), 0);
    defs_process_user user {};
    EXPECT_NE(get_user_from_image_roofs(root.c_str(), &host, "app:large", nullptr, &user), 0);
    free(user.additional_gids);
    ASSERT_NE(g_isulad_errmsg, nullptr);
    EXPECT_NE(strstr(g_isulad_errmsg, "buffer limit"), nullptr);
}

TEST_F(ServiceGroupsTest, GroupOpenFailurePreservesIdentity)
{
    config.user = app;
    ASSERT_EQ(make_userns_remap(spec.get(), "100000:100000:200"), 0);
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    auto *saved = spec->process->user;
    ASSERT_NE(saved, nullptr);
    MOCK_SET_V(util_fopen, DenyGroupOpen);
    EXPECT_NE(service_update_process_user(&cont, spec.get()), 0);
    EXPECT_EQ(saved, spec->process->user);
    ASSERT_NE(g_isulad_errmsg, nullptr);
    EXPECT_NE(strstr(g_isulad_errmsg, strerror(EACCES)), nullptr);

    DAEMON_CLEAR_ERRMSG();
    EXPECT_NE(service_prepare_exec_user(&cont, "app", &loaded, &user), 0);
    EXPECT_EQ(nullptr, user);
    ASSERT_NE(g_isulad_errmsg, nullptr);
    EXPECT_NE(strstr(g_isulad_errmsg, "/etc/group"), nullptr);
    EXPECT_NE(strstr(g_isulad_errmsg, strerror(EACCES)), nullptr);
}

TEST_F(ServiceGroupsTest, DefaultExecDoesNotReopenGroupFile)
{
    ASSERT_NO_FATAL_FAILURE(StartAndSave());
    MOCK_SET_V(util_fopen, DenyGroupOpen);
    CheckExec(nullptr, UID_ROOT, GID_ROOT, { GID_SHARED, GID_ROOT });
    EXPECT_EQ(nullptr, g_isulad_errmsg);
}
