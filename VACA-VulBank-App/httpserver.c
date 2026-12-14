#include <winsock2.h>
#include "httpserver.h"
#include "api.h"
#include "proxy.h"
#include <stdio.h>
#include <string.h>
/* ws2_32 linked via build command */

static SOCKET listenSocket = INVALID_SOCKET;
static HANDLE serverThread = NULL;
static volatile BOOL running = FALSE;

void SendResponse(SOCKET client, int status, const char* body, const char* type) {
    char header[8192];
    snprintf(header, sizeof(header),
        "HTTP/1.1 %d OK\r\n"
        "Content-Type: %s\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n%s",
        status, type ? type : "text/plain",
        (int)strlen(body), body);
    send(client, header, strlen(header), 0);
    closesocket(client);
}

DWORD WINAPI HttpServerThread(LPVOID lpParam) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    listenSocket = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(listenSocket, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    int port = *(int*)lpParam;
    HeapFree(GetProcessHeap(), 0, lpParam);

    addr.sin_port = htons(port);

    bind(listenSocket, (struct sockaddr*)&addr, sizeof(addr));
    listen(listenSocket, SOMAXCONN);

    running = TRUE;
    while (running) {
        struct sockaddr_in clientAddr;
        int addrLen = sizeof(clientAddr);
        SOCKET client = accept(listenSocket, (struct sockaddr*)&clientAddr, &addrLen);
        if (client == INVALID_SOCKET) continue;

        char buffer[8192] = {0};
        int recvd = recv(client, buffer, sizeof(buffer) - 1, 0);
        if (recvd <= 0) { closesocket(client); continue; }

        char method[64] = {0}, rawPath[1024] = {0};
        sscanf(buffer, "%s %s", method, rawPath);

        // Handle absolute URLs from proxy requests (e.g. http://host:port/path?query)
        // Convert to relative path for matching
        char* apiPath = rawPath;
        if (strncmp(rawPath, "http://", 7) == 0) {
            apiPath = strchr(rawPath + 7, '/');
            if (!apiPath) apiPath = rawPath;
        } else if (strncmp(rawPath, "https://", 8) == 0) {
            apiPath = strchr(rawPath + 8, '/');
            if (!apiPath) apiPath = rawPath;
        }

        // Strip query string for path matching
        char path[1024] = {0};
        char* qmark = strchr(apiPath, '?');
        if (qmark) {
            strncpy(path, apiPath, qmark - apiPath);
            path[qmark - apiPath] = 0;
        } else {
            strncpy(path, apiPath, sizeof(path) - 1);
        }

        char response[32768] = {0};
        if (strstr(path, "/api/")) {
            HandleApiRequest(method, path, buffer, response, sizeof(response));
            SendResponse(client, 200, response, "application/json");
        } else {
            SendResponse(client, 404, "{\"error\":\"Not found\"}", "application/json");
        }
    }

    closesocket(listenSocket);
    WSACleanup();
    return 0;
}

BOOL StartHttpServer(int port) {
    int* pPort = (int*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(int));
    if (!pPort) return FALSE;
    *pPort = port;
    serverThread = CreateThread(NULL, 0, HttpServerThread, pPort, 0, NULL);
    if (!serverThread) {
        HeapFree(GetProcessHeap(), 0, pPort);
        return FALSE;
    }
    return TRUE;
}

void StopHttpServer() {
    running = FALSE;
    closesocket(listenSocket);
    if (serverThread) {
        WaitForSingleObject(serverThread, 1000);
        CloseHandle(serverThread);
    }
}