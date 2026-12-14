#ifndef HTTPSERVER_H
#define HTTPSERVER_H
#include <windows.h>

BOOL StartHttpServer(int port);
void StopHttpServer();
DWORD WINAPI HttpServerThread(LPVOID lpParam);
void SendResponse(SOCKET client, int status, const char* body, const char* type);

#endif