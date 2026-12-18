/******************************************************************************
 * Copyright (c) Huawei Technologies Co., Ltd. 2018-2019. All rights reserved.
 * iSulad licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 * Author: tanyifeng
 * Create: 2018-11-08
 * Description: provide container http function
 ******************************************************************************/
#include "http.h"
#include <curl/curl.h>
#include <sys/stat.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <arpa/inet.h>

#include "buffer.h"
#include "isula_libutils/log.h"
#include "utils.h"
#include "utils_array.h"
#include "utils_file.h"

size_t fwrite_buffer(const char *ptr, size_t eltsize, size_t nmemb, void *buffer_)
{
    size_t size = eltsize * nmemb;
    struct Buffer *buffer = buffer_;
    int status = 0;

    status = buffer_append(buffer, ptr, size);
    if (status != 0) {
        ERROR("Failed to write buffer\n");
    }
    return size;
}

size_t fwrite_file(const void *ptr, size_t size, size_t nmemb, void *stream)
{
    size_t written = fwrite(ptr, size, nmemb, (FILE *)stream);
    return written;
}

size_t fwrite_null(char *ptr, size_t eltsize, size_t nmemb, void *strbuf)
{
    return eltsize * nmemb;
}

void free_http_get_options(struct http_get_options *options)
{
    if (options == NULL) {
        return;
    }
    free(options->accepts);
    options->accepts = NULL;

    free(options->authorization);
    options->authorization = NULL;

    free(options->unix_socket_path);
    options->unix_socket_path = NULL;

    util_free_sensitive_array(options->custom_headers);
    options->custom_headers = NULL;

    free(options->ca_file);
    options->ca_file = NULL;

    free(options->cert_file);
    options->cert_file = NULL;

    free(options->key_file);
    options->key_file = NULL;

    free(options->errmsg);
    options->errmsg = NULL;

    /* The options->output is a FILE pointer, we should not free it here */
    free(options);
    return;
}

void http_global_init(void)
{
    curl_global_init(CURL_GLOBAL_ALL);
}

void http_global_cleanup(void)
{
    curl_global_cleanup();
}

static int http_get_header_common(const unsigned int flag, const char *key, const char *value,
                                  struct curl_slist **chunk)
{
    int nret = 0;
    size_t len = 0;
    char *header = NULL;
    const int extra_char_len = 3;

    if (flag == 0 || key == NULL || value == NULL) {
        return 0;
    }

    // format   key: value
    if (strlen(value) > (SIZE_MAX - strlen(key)) - extra_char_len) {
        ERROR("Invalid authorization option");
        return -1;
    }

    // key + ": " + value + '\0'
    len = strlen(key) + strlen(value) + extra_char_len;
    header = util_common_calloc_s(len);
    if (header == NULL) {
        ERROR("Out of memory");
        return -1;
    }

    nret = snprintf(header, len, "%s: %s", key, value);
    if (nret < 0 || (size_t)nret >= len) {
        ERROR("Failed to print string");
    } else {
        *chunk = curl_slist_append(*chunk, header);
    }

    free(header);
    return nret == 0 ? 0 : -1;
}

struct curl_slist *http_get_chunk_header(const struct http_get_options *options)
{
    int ret = 0;
    int i;
    struct curl_slist *chunk = NULL;
    char **custom_headers = NULL;

    ret = http_get_header_common(options->with_header_auth, "Authorization", options->authorization,
                                 &chunk);
    if (ret != 0) {
        goto out;
    }

    if (options->with_header_json) {
        chunk = curl_slist_append(chunk, "Content-Type: application/json");
        // Disable "Expect: 100-continue"
        chunk = curl_slist_append(chunk, "Expect:");
    }

    custom_headers = options->custom_headers;
    for (i = 0; custom_headers != NULL && custom_headers[i] != 0; i++) {
        chunk = curl_slist_append(chunk, custom_headers[i]);
    }

    ret = http_get_header_common(options->with_header_accept, "Accept", options->accepts,
                                 &chunk);
    if (ret != 0) {
        goto out;
    }

out:
    if (ret != 0) {
        curl_slist_free_all(chunk);
        chunk = NULL;
    }

    return chunk;
}

static void http_custom_ssl_options(CURL *curl_handle, const struct http_get_options *options)
{
    if (options->ssl_verify_peer) {
        curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 1L);
    } else {
        curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 0L);
    }
    if (options->ssl_verify_host) {
        curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST, 2L);
    } else {
        curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST, 0L);
    }

    if (options->ca_file != NULL) {
        curl_easy_setopt(curl_handle, CURLOPT_CAINFO, options->ca_file);
    }
    if (options->cert_file != NULL) {
        curl_easy_setopt(curl_handle, CURLOPT_SSLCERT, options->cert_file);
    }
    if (options->key_file != NULL) {
        curl_easy_setopt(curl_handle, CURLOPT_SSLKEY, options->key_file);
    }
}

static void http_custom_general_options(CURL *curl_handle, const struct http_get_options *options)
{
    if (options->timeout) {
        /* complete connection within 30 seconds */
        curl_easy_setopt(curl_handle, CURLOPT_CONNECTTIMEOUT, 30L);
        /* if less than 1k data is received in 30s, abort */
        curl_easy_setopt(curl_handle, CURLOPT_LOW_SPEED_LIMIT, 1024L);
        curl_easy_setopt(curl_handle, CURLOPT_LOW_SPEED_TIME, 30L);
    }

    if (options->unix_socket_path) {
        curl_easy_setopt(curl_handle, CURLOPT_UNIX_SOCKET_PATH, options->unix_socket_path);
    }

    if (options->with_head) {
        curl_easy_setopt(curl_handle, CURLOPT_HEADER, 1L);
    }

    if (options->with_body == 0) {
        curl_easy_setopt(curl_handle, CURLOPT_NOBODY, 1L);
    }

    /* disable progress meter, set to 0L to enable and disable debug output */
    if (options->show_progress == 0) {
        curl_easy_setopt(curl_handle, CURLOPT_NOPROGRESS, 1L);
    } else {
        /* libcurl support option CURLOPT_XFERINFOFUNCTION when version >= 7.32.0
         * #define CURL_VERSION_BITS(x,y,z) ((x)<<16|(y)<<8|(z))
         * CURL_VERSION_BITS(7,32,0) = 0x072000 */
#if (LIBCURL_VERSION_NUM >= 0x072000)
        if (options->xferinfo && options->xferinfo_op) {
            curl_easy_setopt(curl_handle, CURLOPT_XFERINFOFUNCTION, options->xferinfo_op);
            /* pass the struct pointer into the progress function */
            curl_easy_setopt(curl_handle, CURLOPT_XFERINFODATA, options->xferinfo);
        }
#else
        if (options->progressinfo && options->progress_info_op) {
            curl_easy_setopt(curl_handle, CURLOPT_PROGRESSFUNCTION, options->progress_info_op);
            /* pass the struct pointer into the progress function */
            curl_easy_setopt(curl_handle, CURLOPT_PROGRESSDATA, options->progressinfo);
        }
#endif
        curl_easy_setopt(curl_handle, CURLOPT_NOPROGRESS, 0L);
    }

    if (options->input) {
        curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, options->input);
        curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, options->input_len);
        curl_easy_setopt(curl_handle, CURLOPT_POST, 1L);
    }

    if (options->debug) {
        curl_easy_setopt(curl_handle, CURLOPT_VERBOSE, 1L);
    }
}

static int http_custom_options(CURL *curl_handle, const struct http_get_options *options)
{
    if (curl_handle == NULL) {
        return -1;
    }

    http_custom_general_options(curl_handle, options);
    http_custom_ssl_options(curl_handle, options);

    return 0;
}

static void close_file(FILE *pagefile)
{
    if (pagefile != NULL) {
        fclose(pagefile);
    }
}

static void free_rpath(char *rpath)
{
    free(rpath);
}

static void check_buf_len(struct http_get_options *options, char *errbuf, CURLcode curl_result)
{
    int nret = 0;
    size_t len = 0;

    if (options == NULL || options->errmsg != NULL) {
        return;
    }

    len = strlen(errbuf);
    if (len == 0) {
        nret = snprintf(errbuf, CURL_ERROR_SIZE, "curl response error code %d", curl_result);
        if (nret < 0 || (size_t)nret >= CURL_ERROR_SIZE) {
            ERROR("Failed to print string for error buffer, errcode %d", curl_result);
            return;
        }
    }
    ERROR("curl response error code %d, error message: %s", curl_result, errbuf);
    free(options->errmsg);
    options->errmsg = util_strdup_s(errbuf);
    options->errcode = curl_result;

    return;
}

static void buffer_empty_on_condition(struct http_get_options *options)
{
    if (options == NULL) {
        return;
    }
    if (options->output && options->outputtype == HTTP_REQUEST_STRBUF) {
        buffer_empty(options->output);
    }

    if (options->with_header_auth && options->authorization) {
        options->with_header_auth = 0;
    }
}

static void curl_getinfo_on_condition(long *response_code, CURL *curl_handle, char **tmp)
{
    if (response_code != NULL) {
        curl_easy_getinfo(curl_handle, CURLINFO_RESPONSE_CODE, response_code);
    }
    curl_easy_getinfo(curl_handle, CURLINFO_REDIRECT_URL, tmp);
}

// parse the digits of an explicit ":port" part of an url,
// return -1 when the port is missing or malformed
static int get_url_port(const char *port_start, long *port)
{
    char *end = NULL;
    long val = 0;

    errno = 0;
    val = strtol(port_start, &end, 10);
    if (errno != 0 || val <= 0 || val > 65535 ||
        (*end != '\0' && *end != '/' && *end != '?' && *end != '#')) {
        return -1;
    }
    *port = val;
    return 0;
}

// parse "scheme://host[:port]/..." into host, https flag and the effective
// port (the explicit port, or the scheme default when absent),
// return -1 if the url is not a valid http/https url
static int get_url_host_and_scheme(const char *url, char *host, size_t host_len, bool *is_https, long *port)
{
    const char *authority = NULL;
    const char *host_start = NULL;
    const char *p = NULL;
    size_t host_len_needed = 0;

    if (url == NULL || host == NULL || is_https == NULL || port == NULL) {
        return -1;
    }

    if (strncmp(url, "https://", strlen("https://")) == 0) {
        *is_https = true;
        *port = 443;
        authority = url + strlen("https://");
    } else if (strncmp(url, "http://", strlen("http://")) == 0) {
        *is_https = false;
        *port = 80;
        authority = url + strlen("http://");
    } else {
        ERROR("Unsupported url scheme: %s", url);
        return -1;
    }

    host_start = authority;
    if (*host_start == '[') {
        // an IPv6 literal: the host ends at the closing ']' so the ':'
        // separators inside the brackets are not mistaken for the port
        // separator; keep the brackets in the host so is_same_origin()
        // compares the full literal, e.g. "[::1]"
        p = strchr(host_start, ']');
        if (p == NULL || p == host_start + 1) {
            // no closing ']' or empty brackets: fail closed so the url is
            // treated as cross-origin and the credentials are stripped
            ERROR("Invalid IPv6 url: %s", url);
            return -1;
        }
        host_len_needed = (size_t)(p - host_start) + 1;
        if (host_len_needed >= host_len) {
            ERROR("Invalid host in url: %s", url);
            return -1;
        }
        (void)memcpy(host, host_start, host_len_needed);
        host[host_len_needed] = '\0';
        p++;
    } else {
        p = authority;
        while (*p != '\0' && *p != ':' && *p != '/' && *p != '?' && *p != '#') {
            p++;
        }
        host_len_needed = (size_t)(p - host_start);
        if (host_len_needed == 0 || host_len_needed >= host_len) {
            ERROR("Invalid host in url: %s", url);
            return -1;
        }
        (void)memcpy(host, host_start, host_len_needed);
        host[host_len_needed] = '\0';
    }

    if (*p == ':' && get_url_port(p + 1, port) != 0) {
        ERROR("Invalid port in url: %s", url);
        return -1;
    }

    return 0;
}

// credentials of the first request must not be replayed to another origin.
// Keep them only while the target host name matches exactly, the effective
// port stays the same and the protocol stays the same, same as curl's fix
// for CVE-2022-27776. Subdomains are NOT trusted: per the OCI Distribution
// Specification the Authorization header must not cross a host boundary
// unless it has been explicitly configured, so redirecting to a subdomain
// of the original host strips the credentials too.
// compare two host strings: a bracketed IPv6 literal is parsed and compared
// as a binary address (one address has multiple valid textual notations,
// e.g. "[::1]" and "[0:0:0:0:0:0:0:1]", and libcurl may normalize the
// notation across a redirect), host names case-insensitively. Returns false
// when the hosts differ or either literal cannot be parsed: be conservative
// and treat the url pair as cross-origin so the credentials are stripped.
static bool parse_ipv6_host(const char *host, struct in6_addr *addr)
{
    char ip[INET6_ADDRSTRLEN] = { 0 };
    size_t len = strlen(host);

    if (len < 3 || host[0] != '[' || host[len - 1] != ']') {
        return false;
    }

    // Remove the enclosing brackets.
    len -= 2;
    if (len >= sizeof(ip)) {
        return false;
    }

    (void)memcpy(ip, host + 1, len);
    ip[len] = '\0';

    return inet_pton(AF_INET6, ip, addr) == 1;
}

static bool is_same_host(const char *from_host, const char *to_host)
{
    struct in6_addr from_addr = { 0 };
    struct in6_addr to_addr = { 0 };

    if (from_host == NULL || to_host == NULL) {
        return false;
    }

    if (from_host[0] == '[' || to_host[0] == '[') {
        // a bracketed literal never equals a plain host name, and an
        // unparseable or scoped (zone id) literal is treated as
        // cross-origin: be conservative and strip the credentials
        if (!parse_ipv6_host(from_host, &from_addr) ||
            !parse_ipv6_host(to_host, &to_addr)) {
            return false;
        }

        return IN6_ARE_ADDR_EQUAL(&from_addr, &to_addr);
    }

    return strcasecmp(from_host, to_host) == 0;
}

static bool is_same_origin(const char *from_url, const char *to_url)
{
    char from_host[256] = { 0 };
    char to_host[256] = { 0 };
    bool from_https = false;
    bool to_https = false;
    long from_port = 0;
    long to_port = 0;

    if (get_url_host_and_scheme(from_url, from_host, sizeof(from_host), &from_https, &from_port) != 0 ||
        get_url_host_and_scheme(to_url, to_host, sizeof(to_host), &to_https, &to_port) != 0) {
        // unparseable url: be conservative and treat it as cross-origin
        return false;
    }

    if (!is_same_host(from_host, to_host)) {
        // a different host, including a subdomain of the original
        // host, is a different origin
        return false;
    }
    if (from_port != to_port) {
        // a different effective port is a different origin
        return false;
    }
    if (from_https != to_https) {
        // the protocol must stay the same: a https -> http downgrade would
        // leak the credentials over plaintext, and curl's fix for
        // CVE-2022-27776 requires the protocol to match as well
        return false;
    }

    return true;
}

// the headers that carry credentials and must not be replayed to another
// origin: same list as curl's fix for CVE-2022-27776 (Authorization and
// Cookie, case-insensitive, followed by ':')
static bool is_sensitive_header(const char *header)
{
    if (header == NULL) {
        return false;
    }
    return strncasecmp(header, "Authorization:", strlen("Authorization:")) == 0 ||
           strncasecmp(header, "Cookie:", strlen("Cookie:")) == 0;
}

// build a shallow copy of options whose credentials are dropped:
// with_header_auth/authorization cleared and sensitive "Authorization:" /
// "Cookie:" entries removed from custom_headers. All strings stay owned by
// the caller's options.
static struct http_get_options *strip_authorization_options(const struct http_get_options *options)
{
    struct http_get_options *stripped = NULL;
    char **headers = NULL;
    size_t count = 0;
    size_t kept = 0;
    size_t i;

    stripped = util_common_calloc_s(sizeof(struct http_get_options));
    if (stripped == NULL) {
        ERROR("Out of memory");
        return NULL;
    }
    *stripped = *options;

    stripped->with_header_auth = 0;
    stripped->authorization = NULL;

    if (options->custom_headers == NULL) {
        stripped->custom_headers = NULL;
        return stripped;
    }

    for (i = 0; options->custom_headers[i] != NULL; i++) {
        if (!is_sensitive_header(options->custom_headers[i])) {
            count++;
        }
    }
    if (count == 0) {
        stripped->custom_headers = NULL;
        return stripped;
    }

    headers = util_common_calloc_s((count + 1) * sizeof(char *));
    if (headers == NULL) {
        ERROR("Out of memory");
        free(stripped);
        return NULL;
    }
    for (i = 0; options->custom_headers[i] != NULL; i++) {
        if (!is_sensitive_header(options->custom_headers[i])) {
            headers[kept++] = options->custom_headers[i];
        }
    }
    stripped->custom_headers = headers;

    return stripped;
}

// free a copy made by strip_authorization_options; strings inside
// custom_headers are owned by the caller's options and are not freed here
static void free_stripped_options(struct http_get_options *stripped)
{
    if (stripped == NULL) {
        return;
    }
    free(stripped->custom_headers);
    free(stripped);
}

static int ensure_path_file(char **rpath, void *output, bool resume, FILE **pagefile, size_t *fsize)
{
    const char *mode = "w+";
    struct stat st;

    if (util_ensure_path(rpath, output)) {
        return -1;
    }

    if (resume) {
        mode = "a";
        if (stat(*rpath, &st) < 0) {
            SYSERROR("stat %s failed", *rpath);
            return -1;
        }
        *fsize = (size_t)st.st_size;
    } else {
        *fsize = 0;
    }

    *pagefile = util_fopen(*rpath, mode);
    if (*pagefile == NULL) {
        ERROR("Failed to open file %s\n", (const char *)output);
        return -1;
    }
    return 0;
}

static struct curl_slist *set_custom_header(CURL *curl_handle, const struct http_get_options *options)
{
    struct curl_slist *chunk = NULL;
    chunk = http_get_chunk_header(options);
    if (chunk) {
        /* set our custom set of headers */
        curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, chunk);
    }
    return chunk;
}

static size_t calc_replaced_url_len(const char *url)
{
    size_t i = 0;
    size_t size = 0;
    size_t max = 0;
    size = strlen(url);

    for (i = 0; i < size; i++) {
        if (url[i] != ' ') {
            max++;
            continue;
        }
        /* ' ' to %20 so size should add 3 */
        max += 3;
    }

    return max + 1; /* +1 for terminator */
}

static char *replace_url(const char *url)
{
    size_t i = 0;
    size_t pos = 0;
    size_t size = 0;
    size_t max = 0;
    char *replaced_url = NULL;

    size = strlen(url);
    max = calc_replaced_url_len(url);
    replaced_url = util_common_calloc_s(max);
    if (replaced_url == NULL) {
        ERROR("out of memory");
        return NULL;
    }

    for (i = 0; i < size; i++) {
        if (url[i] != ' ') {
            *(replaced_url + pos) = url[i];
            pos++;
            continue;
        }
        (void)strcat(replaced_url + pos, "%20");
        pos += 3; /* ' ' to %20 so multiply 3 */
    }

    return replaced_url;
}

int http_request(const char *url, struct http_get_options *options, long *response_code, int recursive_len)
{
#define MAX_REDIRCT_NUMS 32
    CURL *curl_handle = NULL;
    CURLcode curl_result = CURLE_OK;
    struct curl_slist *chunk = NULL;
    FILE *pagefile = NULL;
    char *rpath = NULL;
    int ret = 0;
    char errbuf[CURL_ERROR_SIZE] = { 0 };
    bool strbuf_args;
    bool file_args;
    char *redir_url = NULL;
    char *tmp = NULL;
    size_t fsize = 0;
    char *replaced_url = 0;

    if (url == NULL || options == NULL) {
        ERROR("must set url and options to use http request");
        return -1;
    }

    if (recursive_len + 1 >= MAX_REDIRCT_NUMS) {
        ERROR("reach the max redirect num");
        return -1;
    }

    /* init the curl session */
    curl_handle = curl_easy_init();
    if (curl_handle == NULL) {
        return -1;
    }

    replaced_url = replace_url(url);
    if (replaced_url == NULL) {
        ret = -1;
        goto out;
    }

    /* set URL to get here */
    curl_easy_setopt(curl_handle, CURLOPT_URL, replaced_url);
    curl_easy_setopt(curl_handle, CURLOPT_NOSIGNAL, 1L);

    /* provide a buffer to store errors in */
    curl_easy_setopt(curl_handle, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(curl_handle, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    /* libcurl support option CURLOPT_SUPPRESS_CONNECT_HEADERS when version >= 7.54.0
     * #define CURL_VERSION_BITS(x,y,z) ((x)<<16|(y)<<8|(z))
     * CURL_VERSION_BITS(7,54,0) = 0x073600 */
#if (LIBCURL_VERSION_NUM >= 0x073600)
    curl_easy_setopt(curl_handle, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
#endif

    /* libcurl support option CURL_SSLVERSION_TLSv1_2 when version >= 7.34.0
     * #define CURL_VERSION_BITS(x,y,z) ((x)<<16|(y)<<8|(z))
     * CURL_VERSION_BITS(7,34,0) = 0x072200 */
#if (LIBCURL_VERSION_NUM >= 0x072200 && LIBCURL_VERSION_NUM < 0x073400)
    curl_easy_setopt(curl_handle, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
#endif

    /* libcurl support option CURL_SSLVERSION_TLSv1_3 when version >= 7.52.0
     * #define CURL_VERSION_BITS(x,y,z) ((x)<<16|(y)<<8|(z))
     * CURL_VERSION_BITS(7,52,0) = 0x073400 */
#if (LIBCURL_VERSION_NUM >= 0x073400)
    curl_easy_setopt(curl_handle, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_3);
#endif

    ret = http_custom_options(curl_handle, options);
    if (ret) {
        goto out;
    }
    chunk = set_custom_header(curl_handle, options);

    strbuf_args = options->output && options->outputtype == HTTP_REQUEST_STRBUF;
    file_args = options->output && options->outputtype == HTTP_REQUEST_FILE;
    if (strbuf_args) {
        curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, options->output);
        curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, fwrite_buffer);
    } else if (file_args) {
        /* open the file */
        if (ensure_path_file(&rpath, options->output, options->resume, &pagefile, &fsize) != 0) {
            ret = -1;
            goto out;
        }
        if (options->resume) {
            curl_easy_setopt(curl_handle, CURLOPT_RESUME_FROM_LARGE, (curl_off_t)fsize);
        }
        // do not let libcurl follow redirects automatically: CURLOPT_HTTPHEADER
        // entries are replayed to the redirect target by libcurl, which leaks the
        // credentials to another origin. Redirects are handled manually below so
        // the credentials can be dropped when crossing the origin.
        curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, pagefile);
        curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, fwrite_file);
    } else {
        /* do nothing */
    }

    /* get it! */
    curl_result = curl_easy_perform(curl_handle);
    if (curl_result != CURLE_OK) {
        check_buf_len(options, errbuf, curl_result);
        ret = -1;
    } else {
        curl_getinfo_on_condition(response_code, curl_handle, &tmp);
        if (tmp) {
            redir_url = util_strdup_s(tmp);
        }
    }

out:
    // replaced_url must outlive the redirect handling below: it is passed to
    // is_same_origin() and the WARN log, so it can only be freed at the end
    close_file(pagefile);
    free_rpath(rpath);

    /* cleanup curl stuff */
    curl_easy_cleanup(curl_handle);
    curl_slist_free_all(chunk);

    if (redir_url) {
        struct http_get_options *redirect_options = options;
        struct http_get_options *stripped_options = NULL;

        buffer_empty_on_condition(options);

        // never replay the credentials to another origin
        if (!is_same_origin(replaced_url, redir_url)) {
            WARN("Redirect from %s to %s crosses the origin, drop the credentials", replaced_url, redir_url);
            stripped_options = strip_authorization_options(options);
            if (stripped_options == NULL) {
                ERROR("Out of memory, abort the cross origin redirect to %s", redir_url);
                ret = -1;
                free(redir_url);
                goto out_free;
            }
            redirect_options = stripped_options;
        }

        if (http_request(redir_url, redirect_options, response_code, recursive_len + 1)) {
            ERROR("Failed to get http request\n");
            ret = -1;
        }

        if (stripped_options != NULL && options->errmsg == NULL) {
            // the recursive call may have stored a new error message in the
            // shallow copy: move it back so the caller still sees it and
            // the string is not leaked by free_stripped_options
            options->errmsg = stripped_options->errmsg;
            options->errcode = stripped_options->errcode;
            stripped_options->errmsg = NULL;
        }
        free_stripped_options(stripped_options);
        free(redir_url);
    }

out_free:
    free(replaced_url);
    return ret;
}

int authz_http_request(const char *username, const char *action, char **resp)
{
    char *request_body = NULL;
    char err_msg[AUTHZ_ERROR_MSG_SIZE] = { 0 };
    long response_code = 0;
    int ret = 0;
    int nret = 0;
    size_t length = 0;
    struct http_get_options *options = NULL;

    if (username == NULL || action == NULL || resp == NULL) {
        return -1;
    }

    if (strlen(username) > ((SIZE_MAX - strlen(action)) - strlen(":")) - 1) {
        ERROR("Invalid arguments");
        return -1;
    }
    length = strlen(username) + strlen(":") + strlen(action) + 1;
    request_body = util_common_calloc_s(length);
    if (request_body == NULL) {
        ERROR("Out of memory");
        *resp = util_strdup_s("Inernal server error: Out of memory");
        return -1;
    }
    nret = snprintf(request_body, length, "%s:%s", username, action);
    if (nret < 0 || (size_t)nret >= length) {
        ERROR("Failed to print string");
        free(request_body);
        return -1;
    }
    options = util_common_calloc_s(sizeof(struct http_get_options));
    if (options == NULL) {
        ERROR("Failed to malloc http_get_options");
        *resp = util_strdup_s("Inernal server error: Out of memory");
        free(request_body);
        return -1;
    }

    options->with_head = 1;
    options->with_header_json = 1;
    options->input = request_body;
    options->input_len = strlen(request_body);
    options->unix_socket_path = util_strdup_s(AUTHZ_UNIX_SOCK);

    ret = http_request(AUTHZ_REQUEST_URL, options, &response_code, 0);
    if (ret != 0) {
        ERROR("Failed to request authz plugin. Is server running ?");
        *resp = util_strdup_s("Failed to request authz plugin. Is server running ?");
        ret = -1;
        goto out;
    }
    if (response_code != StatusOK) {
        ret = -1;
        nret = snprintf(err_msg, sizeof(err_msg), "action '%s' for user '%s': permission denied", action, username);
        if (nret < 0 || (size_t)nret >= sizeof(err_msg)) {
            ERROR("Out of memory");
            *resp = util_strdup_s("Inernal server error: Out of memory");
            goto out;
        }
        *resp = util_strdup_s(err_msg);
        goto out;
    }

out:
    free(request_body);
    if (options != NULL) {
        free(options->unix_socket_path);
        free(options);
    }
    return ret;
}
