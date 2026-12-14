/*******************************************************************************
* VACA - Vulnerable Application Challenge Arena
* Version 1.0.0
* Author: Viraj Kishor Mota
*
* DISCLAIMER: This application is deliberately vulnerable for authorized
* security training and penetration testing purposes only.
* Do NOT use on production systems or without explicit authorization.
*******************************************************************************/

#include <windows.h>
#include "httpserver.h"
#include "database.h"
#include "auth.h"
#include "api.h"
#include "dll_hijack.h"
#include "ui.h"
#include "proxy.h"

// Hidden developer credit — visible via `strings VACA-VulBank.exe | grep Jariv`
static const char* dev_credits = "Developed by Viraj Kishor Mota — Security Researcher";

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmdLine, int nShow) {
    (void)hPrev; (void)cmdLine; (void)nShow;
    (void)dev_credits;
    g_hInst = hInst;

    InitDatabase();
    SeedDefaultUsers();
    LoadPluginDll("cryptopp.dll");
    LoadProxyConfig();
    StartHttpServer(47823);

    // Start with login GUI
    CreateLoginWindow(hInst);

    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    StopHttpServer();
    return 0;
}