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

// Banking feature control IDs
#define ID_BANK_TRANSFER     7001
#define ID_BANK_TXN_HISTORY  7002
#define ID_BANK_BALANCE      7003
#define ID_BANK_DEPOSIT      7004
#define ID_BANK_LOAN         7005
#define ID_BANK_REFRESH      7006

#define ID_TRANSFER_SEARCH    7101
#define ID_TRANSFER_RESULTS   7102
#define ID_TRANSFER_AMOUNT    7103
#define ID_TRANSFER_DESC      7104
#define ID_TRANSFER_SEND      7105
#define ID_TRANSFER_BACK      7106
#define ID_TRANSFER_BALANCE   7107
#define ID_TRANSFER_TO_USER   7108
#define ID_TRANSFER_SEARCH_BTN 7109
#define ID_TRANSFER_SEARCH_RESULTS 7110

#define ID_TXN_LIST           7201
#define ID_TXN_ALL            7202
#define ID_TXN_SENT           7203
#define ID_TXN_RECEIVED       7204
#define ID_TXN_EXPORT         7205
#define ID_TXN_BACK           7206
#define ID_TXN_BALANCE        7207
#define ID_TXN_TITLE          7208

// Deposit window IDs
#define ID_DEPOSIT_AMOUNT    7301
#define ID_DEPOSIT_METHOD    7302
#define ID_DEPOSIT_CONFIRM   7303
#define ID_DEPOSIT_BACK      7304
#define ID_DEPOSIT_BALANCE   7305
#define ID_DEPOSIT_NOTE      7306

// Loan window IDs
#define ID_LOAN_AMOUNT       7401
#define ID_LOAN_PURPOSE      7402
#define ID_LOAN_APPLY        7403
#define ID_LOAN_LIST         7404
#define ID_LOAN_BACK         7405
#define ID_LOAN_BALANCE      7406
#define ID_LOAN_INTEREST     7407
#define ID_LOAN_REFRESH      7408
#define ID_LOAN_APPROVE      7409
#define ID_LOAN_TOTAL        7410

// Function declarations
BOOL CreateLoginWindow(HINSTANCE hInst);
BOOL CreateRegisterWindow(HINSTANCE hInst);
BOOL CreateMainWindow(HINSTANCE hInst);
BOOL CreateChitFundWindow(HINSTANCE hInst);
BOOL CreateProxyWindow(HINSTANCE hInst);
BOOL CreateShopWindow(HINSTANCE hInst);
BOOL CreateTransferWindow(HINSTANCE hInst);
BOOL CreateTransactionWindow(HINSTANCE hInst);
BOOL CreateDepositWindow(HINSTANCE hInst);
BOOL CreateLoanWindow(HINSTANCE hInst);
void ShowMessage(const char* title, const char* msg);
void AppendListBox(HWND hList, const char* text);

// Global window handles
extern HWND g_hLoginWnd;
extern HWND g_hMainWnd;
extern HWND g_hChitWnd;
extern HWND g_hProxyWnd;
extern HWND g_hRegisterWnd;
extern HWND g_hShopWnd;
extern HWND g_hTransferWnd;
extern HWND g_hTxnWnd;
extern HWND g_hDepositWnd;
extern HWND g_hLoanWnd;
extern HINSTANCE g_hInst;

// Proxy config
extern char g_proxyHost[256];
extern int g_proxyPort;
extern BOOL g_proxyEnabled;

#endif