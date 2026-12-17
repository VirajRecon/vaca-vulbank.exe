#include "dll_hijack.h"
#include <stdio.h>

BOOL LoadPluginDll(const char* dllName) {
    HMODULE hModule = LoadLibraryA(dllName);
    if (hModule) {
        OutputDebugStringA("Plugin DLL loaded successfully\n");
        return TRUE;
    }
    // DLL not found - silently continue (vulnerability still exists via LoadLibrary search order)
    return FALSE;
}