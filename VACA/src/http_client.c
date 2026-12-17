// winsock2.h must be included before windows.h (included via http_client.h/proxy.h)
#include <winsock2.h>
#include <stdio.h>
#include <string.h>

#include "http_client.h"
#include "proxy.h"

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif

BOOL HttpClientRequest(const char* method, const char* path, const char* body, char* response, int respSize) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    BOOL result = FALSE;

    if (IsProxyEnabled()) {
        // Route through Burp proxy
        result = MakeRequestThroughProxy(method, "127.0.0.1", 47823, path, body, response, respSize);
        if (result) {
            // Strip HTTP headers from response
            char* bodyStart = strstr(response, "\r\n\r\n");
            if (bodyStart) {
                bodyStart += 4;
                memmove(response, bodyStart, strlen(bodyStart) + 1);
            }
        }
        return result;
    }

    // Direct connection to local embedded server
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return FALSE;

    int timeoutMs = 20000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeoutMs, sizeof(timeoutMs));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons(47823);

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return FALSE;
    }

    char request[8192];
    if (body && strlen(body) > 0) {
        snprintf(request, sizeof(request),
            "%s %s HTTP/1.1\r\n"
            "Host: 127.0.0.1:47823\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n"
            "\r\n%s",
            method, path, (int)strlen(body), body);
    } else {
        snprintf(request, sizeof(request),
            "%s %s HTTP/1.1\r\n"
            "Host: 127.0.0.1:47823\r\n"
            "Connection: close\r\n"
            "\r\n",
            method, path);
    }

    send(s, request, strlen(request), 0);

    int total = 0, n;
    while ((n = recv(s, response + total, respSize - total - 1, 0)) > 0) {
        total += n;
    }
    if (total > 0) response[total] = 0;

    closesocket(s);

    // Strip HTTP headers, keep body only
    char* bodyStart = strstr(response, "\r\n\r\n");
    if (bodyStart) {
        bodyStart += 4;
        memmove(response, bodyStart, strlen(bodyStart) + 1);
    }

    return total > 0;
}
