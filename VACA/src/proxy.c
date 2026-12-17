// winsock2.h must be included before windows.h (included via proxy.h/database.h)
#include <winsock2.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "proxy.h"
#include "database.h"

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif

static char g_proxyHost[256] = "";
static int g_proxyPort = 8080;
static BOOL g_proxyEnabled = FALSE;
static WSADATA g_wsaData;
static int g_wsaInit = 0;

void SaveProxyConfig(const char* host, int port, BOOL enabled) {
    strncpy(g_proxyHost, host, sizeof(g_proxyHost)-1);
    g_proxyPort = port;
    g_proxyEnabled = enabled;

    char val[512];
    snprintf(val, sizeof(val), "%s:%d:%d", host, port, enabled ? 1 : 0);

    // VULN: SQL injection in proxy host field
    char sql[1024];
    snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO config VALUES ('proxy_config', '%s')", val);
    ExecSQL(sql);
}

void LoadProxyConfig() {
    if (!g_wsaInit) {
        WSAStartup(MAKEWORD(2,2), &g_wsaData);
        g_wsaInit = 1;
    }

    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT value FROM config WHERE key='proxy_config'");
    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data) {
        if (rows > 0 && data[1]) {
            char* val = data[1];
            // Parse "host:port:enabled"
            char* firstColon = strchr(val, ':');
            char* secondColon = firstColon ? strchr(firstColon+1, ':') : NULL;
            if (firstColon && secondColon) {
                int hostLen = (int)(firstColon - val);
                if (hostLen > 0 && hostLen < 256) {
                    strncpy(g_proxyHost, val, hostLen);
                    g_proxyHost[hostLen] = 0;
                }
                *secondColon = 0;
                g_proxyPort = atoi(firstColon + 1);
                *secondColon = ':';
                g_proxyEnabled = (*(secondColon + 1) == '1');
            }
        }
        sqlite3_free_table(data);
    }
}

BOOL IsProxyEnabled() { return g_proxyEnabled; }
void GetProxyHost(char* out, int maxLen) { strncpy(out, g_proxyHost, maxLen-1); out[maxLen-1]=0; }
int GetProxyPort() { return g_proxyPort; }

// Forward a raw HTTP request to the configured proxy for interception/logging
void ForwardRequestToProxy(const char* rawRequest, int reqLen) {
    if (!g_proxyEnabled || strlen(g_proxyHost) == 0) return;

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return;

    int timeoutMs = 2000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeoutMs, sizeof(timeoutMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeoutMs, sizeof(timeoutMs));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(g_proxyHost);
    addr.sin_port = htons(g_proxyPort);

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
        send(s, rawRequest, reqLen, 0);
        // Don't wait for response — fire and forget for logging
    }
    closesocket(s);
}

// VULN: HTTP request made through proxy — can be intercepted by Burp Suite
// When proxy is enabled, requests route through the configured proxy
// This allows testing with Burp Suite for request modification and replay
BOOL MakeRequestThroughProxy(const char* method, const char* host, int port,
    const char* path, const char* body, char* response, int respSize)
{
    if (!g_wsaInit) {
        WSAStartup(MAKEWORD(2,2), &g_wsaData);
        g_wsaInit = 1;
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return FALSE;

    // Set 20-second receive timeout for proxy requests (Burp interception may delay)
    int timeoutMs = 20000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeoutMs, sizeof(timeoutMs));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;

    if (g_proxyEnabled) {
        // Connect through proxy
        addr.sin_addr.s_addr = inet_addr(g_proxyHost);
        addr.sin_port = htons(g_proxyPort);
    } else {
        // Connect directly
        addr.sin_addr.s_addr = inet_addr(host);
        addr.sin_port = htons(port);
    }

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return FALSE;
    }

    char request[8192];
    if (g_proxyEnabled) {
        // VULN: Full URL sent to proxy — visible in Burp Suite
        // Proxy: GET http://host:port/path HTTP/1.1
        snprintf(request, sizeof(request), "%s http://%s:%d%s HTTP/1.1\r\nHost: %s:%d\r\n%s%s\r\n",
            method, host, port, path, host, port,
            body ? "Content-Length: " : "",
            body ? "0\r\n" : "");
    } else {
        snprintf(request, sizeof(request), "%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
            method, path, host, port);
    }

    send(s, request, strlen(request), 0);

    // Read response
    int total = 0;
    int n;
    while ((n = recv(s, response + total, respSize - total - 1, 0)) > 0) {
        total += n;
    }
    response[total] = 0;

    closesocket(s);
    return TRUE;
}