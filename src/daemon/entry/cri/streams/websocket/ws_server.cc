/******************************************************************************
 * Copyright (c) Huawei Technologies Co., Ltd. 2019-2021. All rights reserved.
 * iSulad licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 * Author: wujing
 * Create: 2019-01-02
 * Description: provide websocket server functions
 ******************************************************************************/

#include "ws_server.h"
#include <iostream>
#include <chrono>
#include <future>
#include <utility>
#include <sys/resource.h>
#include <isula_libutils/log.h>
#include <isula_libutils/cri_terminal_size.h>
#include "cxxutils.h"
#include "utils.h"
#include "request_cache.h"
#include "constants.h"
#include "callback.h"
#include "cri_helpers.h"

struct lws_context *WebsocketServer::m_context = nullptr;
std::atomic<WebsocketServer *> WebsocketServer::m_instance;
RWMutex WebsocketServer::m_mutex;
std::unordered_map<int, SessionData *> WebsocketServer::m_wsis;

namespace {
const int MAX_BUF_LEN = 256;
const int MAX_HTTP_HEADER_POOL = 8;
const int SESSION_CAPABILITY = 300;
const int MAX_SESSION_NUM = 128;

/*
 * The websocket service runs on a single lws thread shared by every
 * exec/attach session. The stdin pipe is created with O_NONBLOCK, so writing
 * to a pipe whose reader is missing or stuck must not be retried forever
 * (util_write_nointr_in_total busy-waits on EAGAIN and would hang all
 * streams). Bound the retry budget instead of blocking the shared service
 * thread. Any write progress resets the budget, and the budget is large
 * enough to keep up with a briefly back-pressured (slow but alive) reader,
 * so ordinary slow stdin consumption keeps its data.
 *
 * stdin is a continuous byte stream: a frame that could not be delivered in
 * full within the budget must never be skipped while later frames still go
 * through, otherwise the consumer receives two unrelated chunks spliced
 * together (a hole in the middle of the stream). Therefore both failure
 * kinds terminate that session's stdin channel: a fully dropped frame only
 * truncates the tail of the stream and a partially written frame is reported
 * as truncated, and in both cases the pipe write end is closed so the
 * container side sees EOF and later frames are rejected instead of being
 * appended to a corrupted stream.
 */
const int WS_STDIN_EAGAIN_RETRY_INTERVAL_US = 10 * 1000; // 10ms per retry
const int WS_STDIN_EAGAIN_MAX_RETRIES = 5;               // ~50ms bound in total
const int WS_STDIN_FRAME_WRITTEN = 0;
const int WS_STDIN_FRAME_DROPPED = -1;
const int WS_STDIN_FRAME_TRUNCATED = -2;

int WsWriteStdinFrame(int fd, const char *data, size_t len)
{
    size_t nwritten = 0;
    int retries = 0;

    while (nwritten < len) {
        ssize_t nret = write(fd, data + nwritten, len - nwritten);
        if (nret >= 0) {
            nwritten += static_cast<size_t>(nret);
            retries = 0; // progress: the reader is alive, reset the budget
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            // give a briefly back-pressured reader a bounded chance to
            // drain the pipe, but never busy-wait on a missing or stuck
            // reader
            if (retries++ >= WS_STDIN_EAGAIN_MAX_RETRIES) {
                return (nwritten == 0) ? WS_STDIN_FRAME_DROPPED : WS_STDIN_FRAME_TRUNCATED;
            }
            util_usleep_nointerupt(WS_STDIN_EAGAIN_RETRY_INTERVAL_US);
            continue;
        }
        // EPIPE/EBADF: the reader is gone
        return (nwritten == 0) ? WS_STDIN_FRAME_DROPPED : WS_STDIN_FRAME_TRUNCATED;
    }

    return WS_STDIN_FRAME_WRITTEN;
}

// A truncated stdin frame means the byte stream can no longer be trusted;
// close the pipe write end so the container side sees EOF and later frames
// are dropped instead of being appended to a corrupted stream.
void CloseSessionStdinPipe(SessionData *session)
{
    if (session->pipes.at(1) >= 0) {
        close(session->pipes.at(1));
        session->pipes.at(1) = -1;
    }
}

// Write one stdin frame to the session pipe and keep the stdin byte stream
// consistent: once a stdin channel was closed after a failed frame, any
// later frame is rejected instead of being appended to a truncated stream.
// Return true when this call terminated the stdin channel of the session.
bool WriteStdinFrameToSession(SessionData *session, int socketID, const char *frame, size_t len)
{
    int wret;

    if (session->pipes.at(1) < 0) {
        DEBUG("Stdin channel of socket %d already closed, drop frame with length %zu", socketID, len);
        return false;
    }

    wret = WsWriteStdinFrame(session->pipes.at(1), frame, len);
    if (wret == WS_STDIN_FRAME_WRITTEN) {
        return false;
    }
    if (wret == WS_STDIN_FRAME_DROPPED) {
        ERROR("Stdin pipe of socket %d is not drained in time, drop stdin frame with length %zu "
              "and close stdin channel", socketID, len);
        WsWriteErrorToClient(session, "stdin frame dropped: pipe not drained in time, stdin channel closed");
    } else {
        ERROR("Stdin pipe of socket %d blocked after partial write of %zu bytes, close stdin channel",
              socketID, len);
        WsWriteErrorToClient(session, "stdin frame truncated: pipe blocked after partial write, stdin channel closed");
    }
    // Let the client tell a truncated stdin apart from a normally terminated
    // one: notify once through the error channel before the pipe is closed,
    // so a plain EOF on stdin always means the stream ended intact.
    CloseSessionStdinPipe(session);
    return true;
}
}; // namespace

WebsocketServer *WebsocketServer::GetInstance() noexcept
{
    static std::once_flag flag;

    std::call_once(flag, [] { m_instance = new WebsocketServer; });

    return m_instance;
}

WebsocketServer::WebsocketServer()
{
    m_forceExit = 0;
    m_wsis.reserve(SESSION_CAPABILITY);
}

WebsocketServer::~WebsocketServer()
{
    Shutdown();
}

url::URLDatum WebsocketServer::GetWebsocketUrl()
{
    url::URLDatum wsUrl;
    wsUrl.SetScheme("ws");
    wsUrl.SetHost("localhost:" + std::to_string(m_listenPort));
    return wsUrl;
}

void WebsocketServer::SetListenPort(const int listenPort)
{
    m_listenPort = listenPort;
}

void WebsocketServer::Shutdown()
{
    m_forceExit = 1;
    lws_cancel_service(m_context);
}

int WebsocketServer::InitRWPipe(int read_fifo[])
{
    if ((pipe2(read_fifo, O_NONBLOCK | O_CLOEXEC)) < 0) {
        ERROR("create read pipe(websocket server to lxc pipe) fail!");
        return -1;
    }
    return 0;
}

void WebsocketServer::EmitLog(int level, const char *line)
{
    switch (level) {
        case LLL_ERR:
            ERROR("ws:%s", line);
            break;
        default:
            DEBUG("ws:%s", line);
            break;
    }
}

int WebsocketServer::CreateContext()
{
    /*
        context->lws_lookup is allocated ( sizeof(struct lws *) * max_fds ) spaces,
        In general, max_fds should be the process maximum number of open file descriptor.
        If WS_ULIMIT_FDS set too large, context->lws_lookup will cost too much memory.
        If WS_ULIMIT_FDS set too small, maybe fd > max_fds and context->lws_lookup[fd] will overflow.
    */
    const size_t WS_ULIMIT_FDS { 10240 };

    lws_context_creation_info info { 0x00 };
    lws_set_log_level(LLL_ERR | LLL_WARN | LLL_NOTICE | LLL_INFO | LLL_DEBUG, WebsocketServer::EmitLog);

    info.port = m_listenPort;
    info.iface = "127.0.0.1";
    info.protocols = m_protocols;
    info.ssl_cert_filepath = nullptr;
    info.ssl_private_key_filepath = nullptr;
    info.gid = -1;
    info.uid = -1;
    info.options = LWS_SERVER_OPTION_VALIDATE_UTF8 | LWS_SERVER_OPTION_DISABLE_IPV6;
    info.max_http_header_pool = MAX_HTTP_HEADER_POOL;
    info.extensions = nullptr;

    /* daemon set RLIMIT_NOFILE to a large value at main.c,
     * belowing lws_create_context limit the fds of websocket to RLIMIT_NOFILE,
     * and malloced memory according to it. To reduce memory, we recover it to WS_ULIMIT_FDS before create m_context.
    */
    rlimit oldLimit, newLimit;
    newLimit.rlim_cur = WS_ULIMIT_FDS;
    newLimit.rlim_max = WS_ULIMIT_FDS;
    int limited = prlimit(0, RLIMIT_NOFILE, &newLimit, &oldLimit);
    if (limited != 0) {
        SYSWARN("Can not set ulimit of RLIMIT_NOFILE");
    }
    m_context = lws_create_context(&info);
    if (m_context == nullptr) {
        ERROR("libwebsocket create m_context failed!");
        return -1;
    }
    if (limited == 0) {
        if (setrlimit(static_cast<int>(RLIMIT_NOFILE), &oldLimit) != 0) {
            SYSWARN("Can not set ulimit of RLIMIT_NOFILE");
        }
    }

    return 0;
}

void WebsocketServer::RegisterCallback(const std::string &path, std::shared_ptr<StreamingServeInterface> callback)
{
    m_handler.RegisterCallback(path, callback);
}

void WebsocketServer::CloseAllWsSession()
{
    WriteGuard<RWMutex> lock(m_mutex);
    for (auto it = m_wsis.begin(); it != m_wsis.end(); ++it) {
        it->second->EraseAllMessage();
        close(it->second->pipes.at(0));
        close(it->second->pipes.at(1));
        (void)sem_destroy(it->second->syncCloseSem);
        delete it->second->syncCloseSem;
        delete it->second->sessionMutex;
        delete it->second;
    }
    m_wsis.clear();
}

void WebsocketServer::CloseWsSession(int socketID)
{
    m_mutex.wrlock();
    auto it = m_wsis.find(socketID);
    if (it == m_wsis.end()) {
        m_mutex.unlock();
        return;
    }

    auto session = it->second;
    it->second = nullptr;
    m_wsis.erase(it);
    m_mutex.unlock();

    std::thread([session]() {
        prctl(PR_SET_NAME, "WSSessionGC");
        session->CloseSession();
        session->EraseAllMessage();
        // close the pipe write endpoint first, make sure io copy thread exit,
        // otherwise epoll will trigger EOF
        if (session->pipes.at(1) >= 0) {
            close(session->pipes.at(1));
            session->pipes.at(1) = -1;
        }

        while(sem_wait(session->syncCloseSem) == -1 && errno == EINTR) {
            continue;
        }
        (void)sem_destroy(session->syncCloseSem);
        delete session->syncCloseSem;
        session->syncCloseSem = nullptr;
        close(session->pipes.at(0));
        delete session->sessionMutex;
        session->sessionMutex = nullptr;
        delete session;
    }).detach();
}

int WebsocketServer::GenerateSessionData(SessionData *session, const std::string &containerID) noexcept
{
    char *suffix = nullptr;
    int readPipeFd[2] = { -1, -1 };
    std::mutex *bufMutex = nullptr;
    sem_t *syncCloseSem = nullptr;

    suffix = CRIHelpers::GenerateExecSuffix();
    if (suffix == nullptr) {
        ERROR("Failed to generate suffix(id)");
        return -1;
    }

    if (InitRWPipe(readPipeFd) < 0) {
        ERROR("failed to init read/write pipe!");
        goto out;
    }

    bufMutex = new std::mutex;
    syncCloseSem = new sem_t;

    if (sem_init(syncCloseSem, 0, 0) != 0) {
        ERROR("Semaphore initialization failed");
        goto out;
    }

    session->pipes = std::array<int, MAX_ARRAY_LEN> { readPipeFd[0], readPipeFd[1] };
    session->sessionMutex = bufMutex;
    session->syncCloseSem = syncCloseSem;
    session->close = false;
    session->completeStdin = true;
    session->containerID = containerID;
    session->suffix = std::string(suffix);

    free(suffix);

    return 0;

out:
    if (suffix != nullptr) {
        free(suffix);
    }
    if (readPipeFd[1] >= 0) {
        close(readPipeFd[1]);
    }
    if (readPipeFd[0] >= 0) {
        close(readPipeFd[0]);
    }
    if (bufMutex != nullptr) {
        delete bufMutex;
    }
    if (syncCloseSem) {
        delete syncCloseSem;
    }

    return -1;
}

int WebsocketServer::RegisterStreamTask(struct lws *wsi) noexcept
{
    char buf[MAX_BUF_LEN] { 0 };
    lws_hdr_copy(wsi, buf, sizeof(buf), WSI_TOKEN_GET_URI);
    if (strlen(buf) == 0) {
        ERROR("invalid url");
        return -1;
    }

    buf[sizeof(buf) - 1] = '\0';
    // format: "/cri/" + method + "/" + token + "/" + arg(container=cmd)
    auto vec = CXXUtils::Split(buf + 1, '/');
    auto *cache = RequestCache::GetInstance();
    // buffer contains at least 3 parts: cri, method, token
    if (vec.size() < 3 || !m_handler.IsValidMethod(vec.at(1)) || !cache->IsValidToken(vec.at(2))) {
        ERROR("invalid url(%s): incorrect format!", buf);
        return -1;
    }

    int socketID = lws_get_socket_fd(wsi);
    if (m_wsis.count(socketID) != 0) {
        ERROR("socketID already exist!");
        return -1;
    }

    if (m_wsis.size() > MAX_SESSION_NUM) {
        ERROR("too many connection sessions");
        return -1;
    }

    auto containerID = cache->GetContainerIDByToken(vec.at(2));
    if (containerID.empty()) {
        ERROR("Failed to get container id from %s request", vec.at(1).c_str());
        return -1;
    }

    auto *session = new (std::nothrow) SessionData;
    if (session == nullptr) {
        ERROR("Out of memory");
        return -1;
    }
    if (GenerateSessionData(session, containerID) != 0) {
        ERROR("failed to fill generate session data");
        delete session;
        return -1;
    }

    auto suffixID = session->suffix;
    auto insertRet = m_wsis.insert(std::make_pair(socketID, session));
    if (!insertRet.second) {
        ERROR("failed to insert session data to map");
        delete session;
        return -1;
    }

    std::thread streamTh([ = ]() {
        StreamTask(&m_handler, session, vec.at(1), vec.at(2)).Run();
    });
    streamTh.detach();

    return 0;
}

void WebsocketServer::DumpHandshakeInfo(struct lws *wsi) noexcept
{
    int n = 0;
    const unsigned char *c = nullptr;
    char buf[MAX_BUF_LEN] { 0 };

    do {
        c = lws_token_to_string((lws_token_indexes)n);
        if (c == nullptr) {
            n++;
            continue;
        }
        int len = lws_hdr_total_length(wsi, (lws_token_indexes)n);
        if (len == 0 || (static_cast<size_t>(len) > sizeof(buf) - 1)) {
            n++;
            continue;
        }

        lws_hdr_copy(wsi, buf, sizeof(buf), (lws_token_indexes)n);
        buf[sizeof(buf) - 1] = '\0';
        DEBUG("    %s = %s", reinterpret_cast<char *>(const_cast<unsigned char *>(c)), buf);
        n++;
    } while (c != nullptr);
}

int WebsocketServer::Wswrite(struct lws *wsi, const unsigned char *message)
{
    auto it = m_wsis.find(lws_get_socket_fd(wsi));
    if (it != m_wsis.end()) {
        if (strlen((const char *)(&message[LWS_PRE + 1])) == 0) {
            return 0;
        }
        auto n = lws_write(wsi, (unsigned char *)(&message[LWS_PRE]), strlen((const char *)(&message[LWS_PRE + 1])) + 1,
                           LWS_WRITE_TEXT);
        if (n < 0) {
            ERROR("ERROR %d writing to socket, hanging up", n);
            return -1;
        }
    }

    return 0;
}

int WebsocketServer::ParseTerminalSize(const char *jsonData, size_t len, uint16_t &width, uint16_t &height)
{
    if (jsonData == nullptr || len == 0) {
        return -1;
    }

    // No terminator is included in json data, and len contains a character occupied by channal
    std::string jsonDataStr { jsonData, len - 1 };
    parser_error err = nullptr;
    int ret = 0;
    // parse json data. eg: {"Width":xx,"Height":xx}
    cri_terminal_size *terminalSize = cri_terminal_size_parse_data(jsonDataStr.c_str(), nullptr, &err);
    if (terminalSize == nullptr) {
        ERROR("Failed to parse json: %s", err);
        ret = -1;
    } else {
        width = terminalSize->width;
        height = terminalSize->height;
    }

    free(err);
    free_cri_terminal_size(terminalSize);

    return ret;
}

int WebsocketServer::ResizeTerminal(int socketID, const char *jsonData, size_t len, const std::string &containerID,
                                    const std::string &suffix)
{
    auto *cb = get_service_executor();
    if (cb == nullptr || cb->container.resize == nullptr) {
        return -1;
    }

    uint16_t width = 0;
    uint16_t height = 0;
    if (ParseTerminalSize(jsonData, len, width, height) != 0) {
        return -1;
    }

    auto *req = static_cast<isulad_container_resize_request *>(
                    util_common_calloc_s(sizeof(struct isulad_container_resize_request)));
    if (req == nullptr) {
        ERROR("Out of memory");
        return -1;
    }

    req->id = util_strdup_s(containerID.c_str());
    req->suffix = util_strdup_s(suffix.c_str());
    req->height = height;
    req->width = width;

    struct isulad_container_resize_response *res = nullptr;
    int ret = cb->container.resize(req, &res);

    isulad_container_resize_request_free(req);
    isulad_container_resize_response_free(res);

    return ret;
}

// Return true when a failed stdin write terminated the stdin channel in this
// call and an error-channel notice was queued for the client.
bool WebsocketServer::Receive(int socketID, const char *in, size_t len, bool complete)
{
    auto it = m_wsis.find(socketID);
    bool stdinTerminated = false;

    if (it == m_wsis.end()) {
        ERROR("Invailed websocket session!");
        return false;
    }

    if (!it->second->IsStdinComplete()) {
        DEBUG("Receive remaning stdin data with length %zu", len);
        // bounded non-blocking write: never hang the shared lws thread on a
        // pipe without a reader; a frame that could not be delivered in
        // full terminates this stdin channel to keep the byte stream
        // consistent
        stdinTerminated = WriteStdinFrameToSession(m_wsis[socketID], socketID, in, len);
        goto out;
    }

    if (*in == WebsocketChannel::RESIZECHANNEL) {
        if (ResizeTerminal(socketID, in + 1, len, it->second->containerID, it->second->suffix) != 0) {
            ERROR("Failed to resize terminal tty");
        }
        if (!complete) {
            ERROR("Resize data too long");
        }
        return false;
    }

    if (*in == WebsocketChannel::STDINCHANNEL) {
        // bounded non-blocking write: never hang the shared lws thread on a
        // pipe without a reader; a frame that could not be delivered in
        // full terminates this stdin channel to keep the byte stream
        // consistent
        stdinTerminated = WriteStdinFrameToSession(m_wsis[socketID], socketID, in + 1, len - 1);
        goto out;
    }

    ERROR("Invalid data: %s", in);

out:
    it->second->SetStdinComplete(complete);
    return stdinTerminated;
}

int WebsocketServer::Callback(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
    switch (reason) {
        case LWS_CALLBACK_HTTP:
            // disable an http request which has come from a client that is not
            // asking to upgrade the connection to a websocket one.
            return -1;
        case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION: {
                WriteGuard<RWMutex> lock(m_mutex);
                WebsocketServer::GetInstance()->DumpHandshakeInfo(wsi);
                if (WebsocketServer::GetInstance()->RegisterStreamTask(wsi) != 0) {
                    // return non-zero here and kill the connection
                    return -1;
                }
                // Trigger polling in LWS_CALLBACK_SERVER_WRITEABLE
                lws_callback_on_writable(wsi);
            }
            break;
        case LWS_CALLBACK_ESTABLISHED: {
                DEBUG("new connection has been established");
            }
            break;
        case LWS_CALLBACK_SERVER_WRITEABLE: {
                ReadGuard<RWMutex> lock(m_mutex);
                int socketID = lws_get_socket_fd(wsi);
                auto it = m_wsis.find(socketID);
                if (it == m_wsis.end()) {
                    DEBUG("invalid session!");
                    // return nonzero from the user callback to close the connection
                    // and callback with the reason of LWS_CALLBACK_CLOSED
                    return -1;
                }

                auto sessionClosed = it->second->IsClosed();
                while (!it->second->buffer.empty()) {
                    auto *message = it->second->FrontMessage();
                    // send success! free it and erase for list
                    if (WebsocketServer::GetInstance()->Wswrite(wsi, const_cast<const unsigned char *>(message)) == 0) {
                        free(message);
                        it->second->PopMessage();
                    } else {
                        // Another case ret > 0, send fail! keep message and send it again!
                        // Or maybe the client was shut down abnormally
                        break;
                    }
                }

                // avoid: push message to buffer and set closed true
                if (sessionClosed) {
                    DEBUG("websocket session disconnected");
                    return -1;
                }
                lws_callback_on_writable(wsi);
            }
            break;
        case LWS_CALLBACK_RECEIVE: {
                ReadGuard<RWMutex> lock(m_mutex);
                size_t bytesLen = lws_remaining_packet_payload(wsi);
                if (WebsocketServer::GetInstance()->Receive(lws_get_socket_fd(wsi), static_cast<const char *>(in),
                                                            len, bytesLen == 0)) {
                    // a failed stdin write terminated the stdin channel and queued a
                    // single error-channel notice for the client: ask lws to flush it
                    lws_callback_on_writable(wsi);
                }
            }
            break;
        case LWS_CALLBACK_CLOSED: {
                DEBUG("connection has been closed");
                int socketID = lws_get_socket_fd(wsi);
                WebsocketServer::GetInstance()->CloseWsSession(socketID);
            }
            break;
        default:
            break;
    }
    return 0;
}

void WebsocketServer::ServiceWorkThread(int threadid)
{
    int n = 0;

    prctl(PR_SET_NAME, "WebsocketServer");

    while (n >= 0 && m_forceExit == 0) {
        n = lws_service(m_context, 0);
        // sleep some time to prevent the CPU from being occupied all the time
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

void WebsocketServer::Start(Errors &err)
{
    if (CreateContext() < 0) {
        err.SetError("Websocket server start failed! please check your network status"
                     "(eg: port " +
                     std::to_string(m_listenPort) + " is occupied)");
        return;
    }
    m_pthreadService = std::thread(&WebsocketServer::ServiceWorkThread, this, 0);
}

void WebsocketServer::Wait()
{
    if (m_pthreadService.joinable()) {
        m_pthreadService.join();
    }

    CloseAllWsSession();

    lws_context_destroy(m_context);
}
