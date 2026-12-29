// SPDX-License-Identifier: MulanPSL-2.0

#include <gtest/gtest.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
#include "execution_network.h"
#include "err_msg.h"
#include "network_files_mock.h"
#include "utils_array.h"
#include "utils.h"

struct ChownCall {
    dev_t device;
    ino_t inode;
    uid_t uid;
    gid_t gid;
};

static std::vector<ChownCall> g_chownCalls;
static bool g_failChown = false;

extern "C" int RecordChown(int fd, uid_t uid, gid_t gid)
{
    struct stat st {};
    if (fstat(fd, &st) != 0) {
        return -1;
    }
    g_chownCalls.push_back({ st.st_dev, st.st_ino, uid, gid });
    if (g_failChown) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

class NetworkFiles : public testing::Test {
protected:
    char root[64] = "/tmp/isulad-network-XXXXXX";
    host_config config {};
    std::string etc;

    void SetUp() override
    {
        ASSERT_NE(nullptr, mkdtemp(root));
        etc = std::string(root) + "/etc";
        ASSERT_EQ(0, mkdir(etc.c_str(), S_IRWXU));
        config.system_container = true;
    }

    void TearDown() override
    {
        util_free_array(config.extra_hosts);
        util_free_array(config.dns);
        util_free_array(config.dns_search);
        util_free_array(config.dns_options);
        g_appendCalls = 0;
        g_failAppendAt = 0;
        g_chownCalls.clear();
        g_failChown = false;
        g_hostnameOpen = {};
        g_etcOpenFlags = 0;
        g_failReadInode = 0;
        g_failCloseInode = 0;
        g_readOnly = false;
        USERNS_REMAP = nullptr;
        DAEMON_CLEAR_ERRMSG();
        if (!etc.empty()) {
            for (auto name : { "/hostname", "/hosts", "/resolv.conf" }) {
                unlink((etc + name).c_str());
            }
            rmdir((etc + "/hostname").c_str());
            rmdir(etc.c_str());
            rmdir(root);
        }
    }

    void ConfigureNetwork()
    {
        ASSERT_EQ(0, util_array_append(&config.extra_hosts, "db:192.0.2.10"));
        ASSERT_EQ(0, util_array_append(&config.dns, "192.0.2.3"));
        ASSERT_EQ(0, util_array_append(&config.dns_search, "corp.test"));
        ASSERT_EQ(0, util_array_append(&config.dns_options, "rotate"));
        config.extra_hosts_len = 1;
        config.dns_len = 1;
        config.dns_search_len = 1;
        config.dns_options_len = 1;
    }

    int Merge()
    {
        return merge_network(&config, root, nullptr, nullptr, "node");
    }

    std::string Read(const std::string &name)
    {
        std::ifstream file(etc + name);
        EXPECT_TRUE(file.is_open());
        return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    }
};

TEST_F(NetworkFiles, CreateMissingFiles)
{
    ASSERT_EQ(0, Merge());
    EXPECT_EQ("node", Read("/hostname"));
    EXPECT_EQ("", Read("/hosts"));
    EXPECT_EQ("", Read("/resolv.conf"));
    ASSERT_EQ(0, Merge());
    EXPECT_EQ("", Read("/resolv.conf"));
}

TEST_F(NetworkFiles, Hostname)
{
    std::ofstream(etc + "/hostname") << " localhost \n";
    ASSERT_EQ(0, Merge());
    EXPECT_EQ("node", Read("/hostname"));
    for (size_t len : { MAX_HOST_NAME_LEN - 1, MAX_HOST_NAME_LEN, MAX_HOST_NAME_LEN + 1 }) {
        std::string value = "localhost";
        value.resize(len - 1, ' ');
        value += '\n';
        std::ofstream(etc + "/hostname") << value;
        ASSERT_EQ(0, Merge());
        EXPECT_EQ(len > MAX_HOST_NAME_LEN ? value : "node", Read("/hostname"));
    }
    for (const auto &value : { std::string("custom\n"), std::string(63, 'a') + "\n",
                               std::string(63, ' ') + "custom\n", std::string("localhost\0custom", 16) }) {
        std::ofstream(etc + "/hostname") << value;
        ASSERT_EQ(0, Merge());
        EXPECT_EQ(value, Read("/hostname"));
    }
}

TEST_F(NetworkFiles, HostnameOpenError)
{
    ASSERT_EQ(0, mkdir((etc + "/hostname").c_str(), S_IRWXU));
    EXPECT_NE(0, Merge());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("hostname"));
}

TEST_F(NetworkFiles, CreateMissingRuntimeResolv)
{
    config.system_container = false;
    ASSERT_EQ(0, merge_network(&config, nullptr, root, "etc", "node"));
    EXPECT_EQ("", Read("/resolv.conf"));
}

#ifdef ENABLE_USERNS_REMAP
TEST_F(NetworkFiles, RuntimeRemapWaitsForResolver)
{
    config.system_container = false;
    USERNS_REMAP = "100001:200002:1";
    std::ofstream(etc + "/hostname") << "node\n";
    std::ofstream(etc + "/hosts") << "# existing\n";
    ASSERT_EQ(0, symlink("hosts", (etc + "/resolv.conf").c_str()));
    EXPECT_NE(0, merge_network(&config, nullptr, root, "etc", "node"));
    EXPECT_TRUE(g_chownCalls.empty());
    ASSERT_EQ(0, unlink((etc + "/resolv.conf").c_str()));
    DAEMON_CLEAR_ERRMSG();
    ASSERT_EQ(0, merge_network(&config, nullptr, root, "etc", "node"));
    ASSERT_EQ(3U, g_chownCalls.size());
    for (const auto &call : g_chownCalls) {
        EXPECT_EQ(100001U, call.uid);
        EXPECT_EQ(200002U, call.gid);
    }
}
#endif

TEST_F(NetworkFiles, MergeHosts)
{
    ASSERT_EQ(0, util_array_append(&config.extra_hosts, "example:192.0.2.2"));
    config.extra_hosts_len = 1;
    std::ofstream(etc + "/hosts") << "127.0.0.1 localhost\n";

    ASSERT_EQ(0, Merge());
    const auto content = Read("/hosts");
    EXPECT_EQ("127.0.0.1 localhost\n192.0.2.2 example\n", content);
    ASSERT_EQ(0, Merge());
    EXPECT_EQ(content, Read("/hosts"));
}

TEST_F(NetworkFiles, MergeDns)
{
    ASSERT_EQ(0, util_array_append(&config.dns, "192.0.2.2"));
    config.dns_len = 1;
    for (bool system : { true, false }) {
        config.system_container = system;
        std::ofstream(etc + "/resolv.conf") << "nameserver 192.0.2.1\n";
        ASSERT_EQ(0, merge_network(&config, root, root, "etc", "node"));
        EXPECT_EQ("nameserver 192.0.2.1\nnameserver 192.0.2.2\n", Read("/resolv.conf"));
    }
}

TEST_F(NetworkFiles, ExistingAliasesAndDnsEntriesDoNotRewriteFiles)
{
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    ASSERT_EQ(0, util_array_append(&config.extra_hosts, "ipv6:2001:db8::1"));
    config.extra_hosts_len++;
    const std::string hosts = "192.0.2.10\tdb.local db # keep\n2001:db8::1 host ipv6";
    const std::string dns = "nameserver 192.0.2.3\nsearch corp.test\noptions rotate\noptions timeout:2";
    std::ofstream(etc + "/hosts") << hosts;
    std::ofstream(etc + "/resolv.conf") << dns;
    const struct timespec times[2] = { { 123456789, 0 }, { 123456789, 0 } };
    for (auto name : { "/hosts", "/resolv.conf" }) {
        ASSERT_EQ(0, utimensat(AT_FDCWD, (etc + name).c_str(), times, 0));
    }

    char remap[] = "100001:200002:1";
    config.user_remap = remap;
    ASSERT_EQ(0, Merge());
    EXPECT_EQ(3U, g_chownCalls.size());
    EXPECT_EQ(hosts, Read("/hosts"));
    EXPECT_EQ(dns, Read("/resolv.conf"));
    for (auto name : { "/hosts", "/resolv.conf" }) {
        struct stat st {};
        ASSERT_EQ(0, stat((etc + name).c_str(), &st));
        EXPECT_EQ(times[1].tv_sec, st.st_mtime);
    }
}

TEST_F(NetworkFiles, MergeEffectiveDnsDirectives)
{
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    config.dns_len = 0;
    auto check = [this](const std::string &before, const std::string &after) {
        std::ofstream(etc + "/resolv.conf") << before;
        ASSERT_EQ(0, Merge());
        EXPECT_EQ(after, Read("/resolv.conf"));
        ASSERT_EQ(0, Merge());
        EXPECT_EQ(after, Read("/resolv.conf"));
    };
    check("search corp.test\ndomain old.test\noptions rotate\n",
          "search corp.test\ndomain old.test\noptions rotate\nsearch corp.test\n");
    check("search corp.test\noptions timeout:2 ; keep\r\nsearch local.test # tail\n",
          "search corp.test\noptions timeout:2 rotate ; keep\r\nsearch local.test corp.test # tail\n");
    check("search local.test\noptions timeout:2\noptions attempts:3",
          "search local.test corp.test\noptions timeout:2\noptions attempts:3 rotate\n");
}

TEST_F(NetworkFiles, RejectMergedFileOverLimitBeforeUpdating)
{
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    std::ofstream(etc + "/hostname") << "localhost\n";
    std::ofstream(etc + "/hosts") << "# original\n";
    const std::string original(REGULAR_FILE_SIZE, '#');
    std::ofstream(etc + "/resolv.conf") << original;
    EXPECT_NE(0, Merge());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("/etc/resolv.conf"));
    EXPECT_EQ("localhost\n", Read("/hostname"));
    EXPECT_EQ("# original\n", Read("/hosts"));
    EXPECT_EQ(original, Read("/resolv.conf"));
}

TEST_F(NetworkFiles, RejectConflictingNetworkFilesBeforeUpdating)
{
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    char remap[] = "100001:200002:1";
    config.user_remap = remap;
    std::ofstream(etc + "/hostname") << "localhost\n";
    std::ofstream(etc + "/hosts") << "# original\n";
    ASSERT_EQ(0, link((etc + "/hosts").c_str(), (etc + "/resolv.conf").c_str()));
    EXPECT_NE(0, Merge());
    EXPECT_TRUE(g_chownCalls.empty());
    EXPECT_EQ("localhost\n", Read("/hostname"));
    EXPECT_EQ("# original\n", Read("/hosts"));
    ASSERT_NE(nullptr, g_isulad_errmsg);
}

TEST_F(NetworkFiles, ReadFailurePreservesFile)
{
    for (auto name : { "/hosts", "/resolv.conf" }) {
        std::ofstream(etc + name) << "# original\n";
        struct stat st {};
        ASSERT_EQ(0, stat((etc + name).c_str(), &st));
        std::ofstream(etc + "/hostname") << "localhost\n";
        g_failReadInode = st.st_ino;
        DAEMON_CLEAR_ERRMSG();
        EXPECT_NE(0, Merge());
        EXPECT_EQ("# original\n", Read(name));
        EXPECT_EQ("localhost\n", Read("/hostname"));
        ASSERT_NE(nullptr, g_isulad_errmsg);
        EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(name));
        EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(strerror(EIO)));
    }
}

TEST_F(NetworkFiles, ReadOnlyEtc)
{
    g_readOnly = true;
    ASSERT_EQ(0, Merge());
    for (auto name : { "/hostname", "/hosts", "/resolv.conf" }) {
        EXPECT_EQ(-1, access((etc + name).c_str(), F_OK));
    }
}

TEST_F(NetworkFiles, RejectEmbeddedNullBeforeUpdating)
{
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    std::ofstream(etc + "/hostname") << "localhost\n";
    const std::string original("a\0b\n", 4);
    for (auto name : { "/hosts", "/resolv.conf" }) {
        SCOPED_TRACE(name);
        std::ofstream(etc + name) << original;
        DAEMON_CLEAR_ERRMSG();
        EXPECT_NE(0, Merge());
        EXPECT_EQ("localhost\n", Read("/hostname"));
        EXPECT_EQ(original, Read(name));
        ASSERT_NE(nullptr, g_isulad_errmsg);
        EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(name));
        ASSERT_EQ(0, unlink((etc + name).c_str()));
    }
}

TEST_F(NetworkFiles, NoRemapSkipsChown)
{
    ASSERT_EQ(0, Merge());
    EXPECT_TRUE(g_chownCalls.empty());
}

TEST_F(NetworkFiles, UserRemap)
{
    char remap[] = "100001:200002:1";
    config.user_remap = remap;
    ASSERT_EQ(0, Merge());
    ASSERT_EQ(3U, g_chownCalls.size());
    for (auto name : { "/hostname", "/hosts", "/resolv.conf" }) {
        SCOPED_TRACE(name);
        struct stat st {};
        ASSERT_EQ(0, stat((etc + name).c_str(), &st));
        auto matches = [&st](const ChownCall &call) {
            return call.device == st.st_dev && call.inode == st.st_ino &&
                   call.uid == 100001 && call.gid == 200002;
        };
        EXPECT_EQ(1, std::count_if(g_chownCalls.begin(), g_chownCalls.end(), matches));
    }
}

TEST_F(NetworkFiles, UserRemapChownFailure)
{
    char remap[] = "100001:200002:1";
    config.user_remap = remap;
    g_failChown = true;
    EXPECT_NE(0, Merge());
    EXPECT_EQ(1U, g_chownCalls.size());
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("/etc/hostname"));
}

TEST_F(NetworkFiles, HostnameReadOnlyFallback)
{
    const auto path = etc + "/hostname";
    const int safeFlags = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    for (int error : { EACCES, EPERM, EROFS }) {
        for (const std::string &value : { std::string("custom\n"), std::string(), std::string("localhost\n") }) {
            std::ofstream(path) << value;
            DAEMON_CLEAR_ERRMSG();
            g_hostnameOpen = {};
            g_hostnameOpen.writeError = error;
            int ret = Merge();
            EXPECT_EQ(2U, g_hostnameOpen.calls);
            EXPECT_EQ(O_RDWR | O_CREAT | safeFlags, g_hostnameOpen.writeFlags);
            EXPECT_EQ(O_RDONLY | safeFlags, g_hostnameOpen.readFlags);
            EXPECT_EQ(value, Read("/hostname"));
            if (value == "custom\n") {
                EXPECT_EQ(0, ret);
                EXPECT_EQ(nullptr, g_isulad_errmsg);
                EXPECT_EQ(0, access((etc + "/hosts").c_str(), F_OK));
                EXPECT_EQ(0, access((etc + "/resolv.conf").c_str(), F_OK));
            } else {
                EXPECT_NE(0, ret);
                ASSERT_NE(nullptr, g_isulad_errmsg);
                EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(strerror(error)));
            }
        }
    }
}

TEST_F(NetworkFiles, MissingHostnamePreservesCreateError)
{
    g_hostnameOpen.writeError = EACCES;
    EXPECT_NE(0, Merge());
    EXPECT_EQ(2U, g_hostnameOpen.calls);
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(strerror(EACCES)));
}

TEST_F(NetworkFiles, RejectLinkedResolver)
{
    char remap[] = "100001:200002:1";
    config.user_remap = remap;
    std::ofstream(etc + "/hostname") << "localhost\n";
    std::ofstream(etc + "/hosts") << "# existing\n";
    ASSERT_EQ(0, util_array_append(&config.extra_hosts, "example:192.0.2.2"));
    config.extra_hosts_len = 1;
    ASSERT_EQ(0, symlink("hosts", (etc + "/resolv.conf").c_str()));
    EXPECT_NE(0, merge_network(&config, root, nullptr, nullptr, "node-a"));
    EXPECT_TRUE(g_chownCalls.empty());
    EXPECT_EQ("localhost\n", Read("/hostname"));
    EXPECT_EQ("# existing\n", Read("/hosts"));
    ASSERT_NE(nullptr, g_isulad_errmsg);
    EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find("/etc/resolv.conf"));

    ASSERT_EQ(0, unlink((etc + "/resolv.conf").c_str()));
    DAEMON_CLEAR_ERRMSG();
    util_free_array(config.extra_hosts);
    config.extra_hosts = nullptr;
    config.extra_hosts_len = 0;
    ASSERT_EQ(0, merge_network(&config, root, nullptr, nullptr, "node-b"));
    EXPECT_EQ("node-b", Read("/hostname"));
    EXPECT_EQ("# existing\n", Read("/hosts"));
}

TEST_F(NetworkFiles, SearchOnlyDirectories)
{
    const mode_t search = S_IXUSR | S_IXGRP | S_IXOTH;
    ASSERT_EQ(0, chmod(etc.c_str(), S_IWUSR | S_IXUSR));
    EXPECT_EQ(0, Merge());
    EXPECT_EQ(O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW, g_etcOpenFlags);
    ASSERT_EQ(0, chmod(etc.c_str(), S_IRWXU));
    ASSERT_EQ(0, access((etc + "/resolv.conf").c_str(), F_OK));
    for (const auto &dir : { std::string(root), etc }) {
        ASSERT_EQ(0, chmod(dir.c_str(), search));
        EXPECT_EQ(0, Merge());
        ASSERT_EQ(0, chmod(dir.c_str(), S_IRWXU));
    }
}

TEST_F(NetworkFiles, RejectLinkedEtc)
{
    const auto target = std::string(root) + "/config";
    ASSERT_EQ(0, rename(etc.c_str(), target.c_str()));
    ASSERT_EQ(0, symlink("config", etc.c_str()));
    EXPECT_NE(0, Merge());
    EXPECT_NE(nullptr, g_isulad_errmsg);
    EXPECT_EQ(0, unlink(etc.c_str()));
    EXPECT_EQ(0, rename(target.c_str(), etc.c_str()));
}

TEST_F(NetworkFiles, CloseFailure)
{
    ASSERT_EQ(0, util_array_append(&config.extra_hosts, "example:192.0.2.2"));
    config.extra_hosts_len = 1;
    ASSERT_EQ(0, util_array_append(&config.dns, "192.0.2.2"));
    config.dns_len = 1;
    for (auto name : { "/hostname", "/hosts", "/resolv.conf" }) {
        SCOPED_TRACE(name);
        std::ofstream(etc + name) << "";
        struct stat st {};
        ASSERT_EQ(0, stat((etc + name).c_str(), &st));
        DAEMON_CLEAR_ERRMSG();
        g_failCloseInode = st.st_ino;
        EXPECT_NE(0, Merge());
        EXPECT_NE(nullptr, g_isulad_errmsg);
        if (g_isulad_errmsg != nullptr) {
            EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(name));
            EXPECT_NE(std::string::npos, std::string(g_isulad_errmsg).find(strerror(EIO)));
        }
    }
}

TEST_F(NetworkFiles, AppendFailurePreservesAllFiles)
{
    char remap[] = "100001:200002:1";
    config.user_remap = remap;
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    const std::string hosts = "# hosts\n127.0.0.1 localhost";
    const std::string dns = "# dns\nnameserver 192.0.2.1";
    for (const auto &original : { dns, dns + "\nsearch old.test # keep\noptions timeout:2" }) {
        auto reset = [this, &hosts, &original]() {
            std::ofstream(etc + "/hostname") << "localhost\n";
            std::ofstream(etc + "/hosts") << hosts;
            std::ofstream(etc + "/resolv.conf") << original;
            g_chownCalls.clear();
            DAEMON_CLEAR_ERRMSG();
            g_appendCalls = 0;
        };
        reset();
        g_failAppendAt = 0;
        ASSERT_EQ(0, Merge());
        const size_t calls = g_appendCalls;
        ASSERT_GT(calls, 0U);
        for (size_t i = 1; i <= calls; ++i) {
            SCOPED_TRACE(i);
            reset();
            g_failAppendAt = i;
            EXPECT_NE(0, Merge());
            EXPECT_EQ(i, g_appendCalls);
            EXPECT_NE(nullptr, g_isulad_errmsg);
            EXPECT_TRUE(g_chownCalls.empty());
            EXPECT_EQ("localhost\n", Read("/hostname"));
            EXPECT_EQ(hosts, Read("/hosts"));
            EXPECT_EQ(original, Read("/resolv.conf"));
        }
    }
}

TEST_F(NetworkFiles, MergeUnterminatedLines)
{
    ASSERT_NO_FATAL_FAILURE(ConfigureNetwork());
    std::ofstream(etc + "/hosts") << "127.0.0.1\tlocalhost";
    auto check = [this](const std::string &before, const std::string &after) {
        std::ofstream(etc + "/resolv.conf") << before;
        ASSERT_EQ(0, Merge());
        EXPECT_EQ(after, Read("/resolv.conf"));
        ASSERT_EQ(0, Merge());
        EXPECT_EQ(after, Read("/resolv.conf"));
        EXPECT_EQ("127.0.0.1\tlocalhost\n192.0.2.10 db\n", Read("/hosts"));
    };
    check("nameserver\t192.0.2.1", "nameserver\t192.0.2.1\nnameserver 192.0.2.3\nsearch corp.test\noptions rotate\n");
    config.dns_len = 0;
    check("search \told.test", "search \told.test corp.test\noptions rotate\n");
    check("options\ttimeout:2", "options\ttimeout:2 rotate\nsearch corp.test\n");
}
