#include "registry_vuln.h"
#include <stdio.h>
#include <string.h>

// VULN: Sensitive data stored in Windows Registry under HKCU\Software\VulnBank
// Any process on the machine can read/modify these values
// Use regedit or Registry Explorer to view: HKCU\Software\VulnBank
#define REGISTRY_PATH "Software\\VulnBank"

void SaveToRegistry(const char* keyName, const char* value) {
    HKEY hKey;
    DWORD disp;

    // VULN: KEY_WRITE access — any process with same user context can modify
    if (RegCreateKeyExA(HKEY_CURRENT_USER, REGISTRY_PATH, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hKey, &disp) == ERROR_SUCCESS) {
        // VULN: Plaintext write — no encryption, no ACL restrictions
        RegSetValueExA(hKey, keyName, 0, REG_SZ, (BYTE*)value, strlen(value) + 1);
        RegCloseKey(hKey);
    }
}

char* ReadFromRegistry(const char* keyName) {
    static char value[1024];
    HKEY hKey;

    value[0] = 0;
    // VULN: KEY_READ access — any process can read
    if (RegOpenKeyExA(HKEY_CURRENT_USER, REGISTRY_PATH, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD size = sizeof(value);
        DWORD type;
        RegQueryValueExA(hKey, keyName, NULL, &type, (BYTE*)value, &size);
        RegCloseKey(hKey);
    }
    return value[0] ? value : NULL;
}

void SaveApiKeyToRegistry(const char* apiKey) {
    // VULN: API key stored in plaintext in registry
    SaveToRegistry("api_key", apiKey);
    // VULN: Also store in a second misleading key name
    SaveToRegistry("app_config", apiKey);
}

void SaveProxyToRegistry(const char* host, int port, BOOL enabled) {
    // VULN: Proxy credentials/config stored in registry
    char buf[512];
    snprintf(buf, sizeof(buf), "%s:%d:%d", host, port, enabled ? 1 : 0);
    SaveToRegistry("proxy_config", buf);

    // VULN: Also store under misleading name
    SaveToRegistry("network_settings", buf);
}

void LoadProxyFromRegistry(char* host, int* port, BOOL* enabled) {
    char* val = ReadFromRegistry("proxy_config");
    if (val) {
        char* firstColon = strchr(val, ':');
        char* secondColon = firstColon ? strchr(firstColon + 1, ':') : NULL;
        if (firstColon && secondColon) {
            int hostLen = (int)(firstColon - val);
            if (hostLen > 0 && hostLen < 256) {
                strncpy(host, val, hostLen);
                host[hostLen] = 0;
            }
            *port = atoi(firstColon + 1);
            *enabled = (*(secondColon + 1) == '1');
        }
    }
}
