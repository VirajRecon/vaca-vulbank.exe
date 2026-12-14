#ifndef PROXY_H
#define PROXY_H
#include <windows.h>

void SaveProxyConfig(const char* host, int port, BOOL enabled);
void LoadProxyConfig();
BOOL IsProxyEnabled();
void GetProxyHost(char* out, int maxLen);
int GetProxyPort();

// Make HTTP request through proxy (when enabled) or directly
BOOL MakeRequestThroughProxy(const char* method, const char* host, int port,
    const char* path, const char* body, char* response, int respSize);

// Forward raw HTTP request to proxy for interception/logging (fire-and-forget)
void ForwardRequestToProxy(const char* rawRequest, int reqLen);

#endif