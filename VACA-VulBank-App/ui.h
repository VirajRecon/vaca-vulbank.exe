#ifndef UI_H
#define UI_H
#include <windows.h>

// Window IDs
#define ID_LOGIN_USERNAME    1001
#define ID_LOGIN_PASSWORD    1002
#define ID_LOGIN_BUTTON      1003
#define ID_REGISTER_BUTTON   1004
#define ID_REG_LINK          1005
#define ID_LOGIN_PROXY       1006
#define ID_LOGIN_SHOWPASS    1007
#define ID_LOGIN_REMEMBER    1008
#define ID_LOGIN_PASS_PLAIN  1009

#define ID_REG_USERNAME      2001
#define ID_REG_PASSWORD      2002
#define ID_REG_CONFIRM       2003
#define ID_REG_CARD          2004
#define ID_REG_CVV           2005
#define ID_REG_EXPIRY        2006
#define ID_REG_SUBMIT        2007
#define ID_REG_BACK          2008

#define ID_FUND_AMOUNT       3001
#define ID_FUND_ADD          3002
#define ID_FUND_LIST         3003
#define ID_FUND_EXPORT       3004
#define ID_FUND_LOGOUT       3005
#define ID_FUND_BALANCE      3006
#define ID_FUND_DESC         3007
#define ID_FUND_DELETE       3008
#define ID_FUND_REFRESH      3009
#define ID_FUND_BROWSER      3010

#define ID_PROXY_HOST        4001
#define ID_PROXY_PORT        4002
#define ID_PROXY_ENABLE      4003
#define ID_PROXY_SAVE        4004
#define ID_PROXY_BACK        4005

#define ID_CHIT_NAME         5001
#define ID_CHIT_AMOUNT       5002
#define ID_CHIT_ADD          5003
#define ID_CHIT_LIST         5004
#define ID_CHIT_DELETE       5005
#define ID_CHIT_TOTAL        5006
#define ID_CHIT_DESC         5007

#define ID_SHOP_BUTTON       6000
#define ID_SHOP_LIST         6001
#define ID_SHOP_BUY          6002
#define ID_SHOP_BACK         6003
#define ID_SHOP_QTY          6004
#define ID_SHOP_BALANCE      6005
#define ID_SHOP_PURCHASES    6006
#define ID_SHOP_REFRESH      6007

// Function declarations
BOOL CreateLoginWindow(HINSTANCE hInst);
BOOL CreateRegisterWindow(HINSTANCE hInst);
BOOL CreateMainWindow(HINSTANCE hInst);
BOOL CreateChitFundWindow(HINSTANCE hInst);
BOOL CreateProxyWindow(HINSTANCE hInst);
BOOL CreateShopWindow(HINSTANCE hInst);
void ShowMessage(const char* title, const char* msg);
void AppendListBox(HWND hList, const char* text);

// Global window handles
extern HWND g_hLoginWnd;
extern HWND g_hMainWnd;
extern HWND g_hChitWnd;
extern HWND g_hProxyWnd;
extern HWND g_hRegisterWnd;
extern HWND g_hShopWnd;
extern HINSTANCE g_hInst;

// Proxy config
extern char g_proxyHost[256];
extern int g_proxyPort;
extern BOOL g_proxyEnabled;

#endif