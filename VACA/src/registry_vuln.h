#ifndef REGISTRY_VULN_H
#define REGISTRY_VULN_H
#include <windows.h>

// VULN: Sensitive data stored in Windows Registry (plaintext, world-readable)
void SaveToRegistry(const char* keyName, const char* value);
char* ReadFromRegistry(const char* keyName);
void SaveApiKeyToRegistry(const char* apiKey);
void SaveProxyToRegistry(const char* host, int port, BOOL enabled);
void LoadProxyFromRegistry(char* host, int* port, BOOL* enabled);

#endif
