#include "ui.h"
#include "database.h"
#include "auth.h"
#include "chitfund.h"
#include "banking.h"
#include "proxy.h"
#include "registry_vuln.h"
#include "http_client.h"
#include <shellapi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <commctrl.h>

#ifdef _MSC_VER
#pragma comment(lib, "comctl32.lib")
#endif

HWND g_hLoginWnd = NULL;
HWND g_hMainWnd = NULL;
HWND g_hChitWnd = NULL;
HWND g_hProxyWnd = NULL;
HWND g_hRegisterWnd = NULL;
HWND g_hShopWnd = NULL;
HWND g_hTransferWnd = NULL;
HWND g_hTxnWnd = NULL;
HWND g_hDepositWnd = NULL;
HWND g_hLoanWnd = NULL;
HINSTANCE g_hInst = NULL;

char g_proxyHost[256] = "";
int g_proxyPort = 8080;
BOOL g_proxyEnabled = FALSE;
static int g_currentUserId = 0;
static char g_currentUser[64] = "";

void ShowMessage(const char* title, const char* msg) {
    MessageBoxA(g_hMainWnd ? g_hMainWnd : g_hLoginWnd, msg, title, MB_OK | MB_ICONINFORMATION);
}

void AppendListBox(HWND hList, const char* text) {
    SendMessageA(hList, LB_ADDSTRING, 0, (LPARAM)text);
}

// ===== LOGIN WINDOW =====
LRESULT CALLBACK LoginProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        // VULN: Show Password toggle — WinSpy reads plaintext when unmasked
        if (id == ID_LOGIN_SHOWPASS) {
            HWND hPass = GetDlgItem(hWnd, ID_LOGIN_PASSWORD);
            int checked = (int)SendDlgItemMessageA(hWnd, ID_LOGIN_SHOWPASS, BM_GETCHECK, 0, 0);
            LONG style = GetWindowLongA(hPass, GWL_STYLE);
            if (checked) {
                style &= ~ES_PASSWORD;
            } else {
                style |= ES_PASSWORD;
            }
            SetWindowLongA(hPass, GWL_STYLE, style);
            char buf[256];
            GetDlgItemTextA(hWnd, ID_LOGIN_PASSWORD, buf, sizeof(buf));
            SetDlgItemTextA(hWnd, ID_LOGIN_PASSWORD, buf);
            // Also sync to hidden control for WinSpy
            SetDlgItemTextA(hWnd, ID_LOGIN_PASS_PLAIN, buf);
        }
        // VULN: Sync password to hidden plaintext control on each keystroke
        if (HIWORD(wParam) == EN_UPDATE && LOWORD(wParam) == ID_LOGIN_PASSWORD) {
            char buf[256];
            GetDlgItemTextA(hWnd, ID_LOGIN_PASSWORD, buf, sizeof(buf));
            SetDlgItemTextA(hWnd, ID_LOGIN_PASS_PLAIN, buf);
        } else if (id == ID_LOGIN_BUTTON) {
            char user[64], pass[64];
            GetDlgItemTextA(hWnd, ID_LOGIN_USERNAME, user, sizeof(user));
            GetDlgItemTextA(hWnd, ID_LOGIN_PASSWORD, pass, sizeof(pass));

            // VULN: No password policy check on login — empty passwords accepted
            ValidatePasswordPolicy(pass);

            BOOL loggedIn = FALSE;
            if (IsProxyEnabled()) {
                // Try through proxy first, fallback to direct call
                char path[1024], resp[4096] = {0};
                snprintf(path, sizeof(path), "/api/login?username=%s&password=%s", user, pass);
                loggedIn = HttpClientRequest("GET", path, NULL, resp, sizeof(resp)) && strstr(resp, "\"status\":\"ok\"");
            }
            if (!loggedIn) {
                // Direct function call (always works)
                loggedIn = LoginUser(user, pass);
            }

            if (loggedIn) {
                // VULN: SQL injection in username during login ID lookup
                char idSql[256];
                snprintf(idSql, sizeof(idSql), "SELECT id FROM users WHERE username='%s'", user);
                int idRows, idCols;
                char** idRes = QuerySQL(idSql, &idRows, &idCols);
                if (idRes && idRows > 0 && idRes[1]) {
                    g_currentUserId = atoi(idRes[1]);
                } else {
                    g_currentUserId = 1; // fallback (vulnerability: wrong user context)
                }
                if (idRes) sqlite3_free_table(idRes);
                strncpy(g_currentUser, user, sizeof(g_currentUser)-1);

                // VULN: Password stored in global variable — readable in memory via Cheat Engine / WinSpy
                // g_currentUser contains the username, pass is on stack but may persist

                // VULN: Remember Me saves credentials to plaintext file
                if (IsDlgButtonChecked(hWnd, ID_LOGIN_REMEMBER)) {
                    SaveCredentialsToFile(user, pass);
                    // VULN: Also save MD5 hash alongside plaintext
                    char* md5 = MD5Hash(pass);
                    SaveToRegistry("last_user", user);
                    SaveToRegistry("last_password_md5", md5);
                }

                ShowWindow(hWnd, SW_HIDE);
                CreateMainWindow(g_hInst);
            } else {
                // VULN: No account lockout — infinite login attempts allowed
                // VULN: User enumeration via separate query
                char sql[1024];
                snprintf(sql, sizeof(sql), "SELECT username FROM users WHERE username='%s'", user);
                int rows, cols;
                char** res = QuerySQL(sql, &rows, &cols);
                if (rows > 0) {
                    ShowMessage("Login Failed", "Wrong password. Try again.");
                } else {
                    ShowMessage("Login Failed", "User not found. Register first.");
                }
                if (res) sqlite3_free_table(res);
            }
        } else if (id == ID_REG_LINK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateRegisterWindow(g_hInst);
        } else if (id == ID_LOGIN_PROXY) {
            ShowWindow(hWnd, SW_HIDE);
            CreateProxyWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateLoginWindow(HINSTANCE hInst) {
    g_hInst = hInst;
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = LoginProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "LoginWindow";
    RegisterClassA(&wc);

    g_hLoginWnd = CreateWindowExA(0, "LoginWindow", "VulnBank - Login",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 420, 340,
        NULL, NULL, hInst, NULL);

    CreateWindowA("STATIC", "VACA Login", WS_CHILD | WS_VISIBLE,
        120, 20, 160, 25, g_hLoginWnd, NULL, hInst, NULL);
    CreateWindowA("STATIC", "Username:", WS_CHILD | WS_VISIBLE,
        50, 70, 80, 20, g_hLoginWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER,
        140, 70, 180, 22, g_hLoginWnd, (HMENU)ID_LOGIN_USERNAME, hInst, NULL);
    CreateWindowA("STATIC", "Password:", WS_CHILD | WS_VISIBLE,
        50, 105, 80, 20, g_hLoginWnd, NULL, hInst, NULL);
    // VULN: Password masked with ES_PASSWORD (shows ●●●●) but WinSpy can read
    // plaintext from the hidden control below (ID_LOGIN_PASS_PLAIN)
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD,
        140, 105, 180, 22, g_hLoginWnd, (HMENU)ID_LOGIN_PASSWORD, hInst, NULL);
    // VULN: Hidden static control with plaintext password — WinSpy/Spy++ enumerates
    // child windows and reads this text directly (WS_DISABLED but still readable)
    CreateWindowA("STATIC", "", WS_CHILD | WS_DISABLED,
        0, 0, 0, 0, g_hLoginWnd, (HMENU)ID_LOGIN_PASS_PLAIN, hInst, NULL);
    // VULN: Show Password checkbox — unmasks password for WinSpy/Spy++ to read
    CreateWindowA("BUTTON", "Show", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        325, 107, 55, 18, g_hLoginWnd, (HMENU)ID_LOGIN_SHOWPASS, hInst, NULL);
    // VULN: Remember Me — saves credentials in plaintext to %APPDATA%\VulnBank\credentials.json
    CreateWindowA("BUTTON", "Remember Me", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        140, 130, 100, 18, g_hLoginWnd, (HMENU)ID_LOGIN_REMEMBER, hInst, NULL);
    CreateWindowA("BUTTON", "Login", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        100, 155, 80, 30, g_hLoginWnd, (HMENU)ID_LOGIN_BUTTON, hInst, NULL);
    CreateWindowA("BUTTON", "Register", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        200, 155, 80, 30, g_hLoginWnd, (HMENU)ID_REG_LINK, hInst, NULL);
    CreateWindowA("STATIC", "Default: admin / admin", WS_CHILD | WS_VISIBLE,
        110, 200, 180, 20, g_hLoginWnd, NULL, hInst, NULL);
    CreateWindowA("BUTTON", "Proxy Settings", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        150, 230, 100, 25, g_hLoginWnd, (HMENU)ID_LOGIN_PROXY, hInst, NULL);

    ShowWindow(g_hLoginWnd, SW_SHOW);
    return TRUE;
}

// ===== REGISTER WINDOW =====
LRESULT CALLBACK RegisterProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    char user[64], pass[64], confirm[64], card[20], cvv[5], expiry[10];

    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == ID_REG_SUBMIT) {
            GetDlgItemTextA(hWnd, ID_REG_USERNAME, user, sizeof(user));
            GetDlgItemTextA(hWnd, ID_REG_PASSWORD, pass, sizeof(pass));
            GetDlgItemTextA(hWnd, ID_REG_CONFIRM, confirm, sizeof(confirm));
            GetDlgItemTextA(hWnd, ID_REG_CARD, card, sizeof(card));
            GetDlgItemTextA(hWnd, ID_REG_CVV, cvv, sizeof(cvv));
            GetDlgItemTextA(hWnd, ID_REG_EXPIRY, expiry, sizeof(expiry));

            // VULN: Weak password policy — no complexity requirements
            // ValidatePasswordPolicy always returns TRUE (no validation)
            if (!ValidatePasswordPolicy(pass)) {
                // This code is never reached — policy always passes
                ShowMessage("Error", "Password does not meet requirements");
                break;
            }

            if (strcmp(pass, confirm) != 0) {
                ShowMessage("Error", "Passwords do not match");
                break;
            }

            BOOL registered = FALSE;
            if (IsProxyEnabled()) {
                char path[2048], resp[4096] = {0};
                snprintf(path, sizeof(path), "/api/register?username=%s&password=%s&card=%s&cvv=%s&expiry=%s",
                    user, pass, card, cvv, expiry);
                registered = HttpClientRequest("GET", path, NULL, resp, sizeof(resp)) && strstr(resp, "\"status\":\"ok\"");
            }
            if (!registered) {
                // Direct SQL call (always works)
                char sql[2048];
                snprintf(sql, sizeof(sql),
                    "INSERT INTO users (username, password, role, credit_card, cvv, expiry, card_holder, balance) "
                    "VALUES ('%s', '%s', 'user', '%s', '%s', '%s', '%s', 1000.00)",
                    user, pass, card, cvv, expiry, user);
                registered = (ExecSQL(sql) == SQLITE_OK);
            }
            if (registered) {
                ShowMessage("Success", "Account created! You can now login.");
                ShowWindow(hWnd, SW_HIDE);
                CreateLoginWindow(g_hInst);
            } else {
                ShowMessage("Error", "Registration failed. Username may already exist.");
            }
        } else if (id == ID_REG_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateLoginWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateRegisterWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = RegisterProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "RegisterWindow";
    RegisterClassA(&wc);

    g_hRegisterWnd = CreateWindowExA(0, "RegisterWindow", "VACA - Register",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 420, 400,
        NULL, NULL, hInst, NULL);

    int y = 20;
    CreateWindowA("STATIC", "Create Account", WS_CHILD | WS_VISIBLE, 130, y, 200, 25, g_hRegisterWnd, NULL, hInst, NULL); y+=35;
    CreateWindowA("STATIC", "Username:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hRegisterWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 200, 22, g_hRegisterWnd, (HMENU)ID_REG_USERNAME, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "Password:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hRegisterWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD, 130, y, 200, 22, g_hRegisterWnd, (HMENU)ID_REG_PASSWORD, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "Confirm:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hRegisterWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD, 130, y, 200, 22, g_hRegisterWnd, (HMENU)ID_REG_CONFIRM, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "Card No:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hRegisterWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "4111111111111111", WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 200, 22, g_hRegisterWnd, (HMENU)ID_REG_CARD, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "CVV:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hRegisterWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "123", WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 60, 22, g_hRegisterWnd, (HMENU)ID_REG_CVV, hInst, NULL);
    CreateWindowA("STATIC", "Expiry:", WS_CHILD | WS_VISIBLE, 210, y, 50, 20, g_hRegisterWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "12/26", WS_CHILD | WS_VISIBLE | WS_BORDER, 260, y, 70, 22, g_hRegisterWnd, (HMENU)ID_REG_EXPIRY, hInst, NULL); y+=35;
    CreateWindowA("BUTTON", "Submit", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 100, y, 80, 30, g_hRegisterWnd, (HMENU)ID_REG_SUBMIT, hInst, NULL);
    CreateWindowA("BUTTON", "Back", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 200, y, 80, 30, g_hRegisterWnd, (HMENU)ID_REG_BACK, hInst, NULL);

    ShowWindow(g_hRegisterWnd, SW_SHOW);
    return TRUE;
}

// ===== MAIN WINDOW =====
LRESULT CALLBACK MainProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == 5000) {
            ShellExecuteA(NULL, "open", "https://github.com/VirajRecon/vaca-vulbank.exe", NULL, NULL, SW_SHOWNORMAL);
        } else if (id == ID_FUND_BROWSER) {
            ShellExecuteA(NULL, "open", "http://127.0.0.1:47823", NULL, NULL, SW_SHOWNORMAL);
        } else if (id == ID_SHOP_BUTTON) {
            ShowWindow(hWnd, SW_HIDE);
            CreateShopWindow(g_hInst);
        } else if (id == ID_BANK_TRANSFER) {
            ShowWindow(hWnd, SW_HIDE);
            CreateTransferWindow(g_hInst);
        } else if (id == ID_BANK_TXN_HISTORY) {
            ShowWindow(hWnd, SW_HIDE);
            CreateTransactionWindow(g_hInst);
        } else if (id == ID_BANK_DEPOSIT) {
            ShowWindow(hWnd, SW_HIDE);
            CreateDepositWindow(g_hInst);
        } else if (id == ID_BANK_LOAN) {
            ShowWindow(hWnd, SW_HIDE);
            CreateLoanWindow(g_hInst);
        } else if (id == ID_FUND_ADD) {
            ShowWindow(hWnd, SW_HIDE);
            CreateChitFundWindow(g_hInst);
        } else if (id == ID_FUND_EXPORT) {
            // VULN: CSV injection via export
            ExportChitFundsCSV(g_currentUserId);
            ShowMessage("Exported", "ChitFunds exported to Desktop\\ChitFunds_Export.csv\nOpen in Excel to trigger CSV injection.");
        } else if (id == ID_PROXY_SAVE || id == 4004) {
            ShowWindow(hWnd, SW_HIDE);
            CreateProxyWindow(g_hInst);
        } else if (id == ID_FUND_REFRESH || id == 3009 || id == ID_BANK_REFRESH) {
            HWND hList = GetDlgItem(hWnd, ID_FUND_LIST);
            SendMessageA(hList, LB_RESETCONTENT, 0, 0);

            // Always use direct function calls for GUI display
            double total = GetTotalChitFunds(g_currentUserId);
            char buf[128];
            snprintf(buf, sizeof(buf), "Total Balance: %.2f", total);
            SetDlgItemTextA(hWnd, ID_FUND_BALANCE, buf);

            int count;
            ChitFund* funds = GetChitFunds(g_currentUserId, &count);
            for (int i = 0; i < count; i++) {
                char line[512];
                snprintf(line, sizeof(line), "[%d] %s - Rs.%.2f (%s) - %s",
                    funds[i].id, funds[i].name, funds[i].amount, funds[i].date, funds[i].description);
                AppendListBox(hList, line);
            }
            free(funds);

            // Also refresh banking balance
            double userBal = GetUserBalance(g_currentUserId);
            char balStr[128];
            snprintf(balStr, sizeof(balStr), "Account Balance: $%.2f", userBal);
            SetDlgItemTextA(hWnd, ID_BANK_BALANCE, balStr);
            double totalLoan = GetTotalLoanBalance(g_currentUserId);
            char loanBalStr[128];
            snprintf(loanBalStr, sizeof(loanBalStr), "Outstanding Loans: $%.2f", totalLoan);
            SetDlgItemTextA(hWnd, ID_LOAN_TOTAL, loanBalStr);
        } else if (id == ID_FUND_DELETE) {
            HWND hList = GetDlgItem(hWnd, ID_FUND_LIST);
            int sel = (int)SendMessageA(hList, LB_GETCURSEL, 0, 0);
            if (sel != LB_ERR) {
                char buf[256];
                SendMessageA(hList, LB_GETTEXT, sel, (LPARAM)buf);
                int fundId;
                if (sscanf(buf, "[%d]", &fundId) == 1) {
                    DeleteChitFund(fundId);
                    // Refresh
                    SendMessageA(hWnd, WM_COMMAND, ID_FUND_REFRESH, 0);
                }
            }
        } else if (id == ID_FUND_LOGOUT) {
            ShowWindow(hWnd, SW_HIDE);
            CreateLoginWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateMainWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = MainProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "MainWindow";
    RegisterClassA(&wc);

    g_hMainWnd = CreateWindowExA(0, "MainWindow", "VACA - Vulnerable Application Challenge Arena",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 750,
        NULL, NULL, hInst, NULL);

    // User info
    char title[128];
    snprintf(title, sizeof(title), "Welcome, %s (ID: %d)", g_currentUser, g_currentUserId);
    CreateWindowA("STATIC", title, WS_CHILD | WS_VISIBLE, 20, 10, 350, 25, g_hMainWnd, NULL, hInst, NULL);

    // Balance
    double total = GetTotalChitFunds(g_currentUserId);
    char bal[128];
    snprintf(bal, sizeof(bal), "Total Balance: %.2f", total);
    CreateWindowA("STATIC", bal, WS_CHILD | WS_VISIBLE, 20, 38, 250, 20, g_hMainWnd, (HMENU)ID_FUND_BALANCE, hInst, NULL);

    // ChitFund list
    CreateWindowA("STATIC", "Your Chit Funds:", WS_CHILD | WS_VISIBLE, 20, 68, 200, 20, g_hMainWnd, NULL, hInst, NULL);
    HWND hList = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
        20, 90, 540, 220, g_hMainWnd, (HMENU)ID_FUND_LIST, hInst, NULL);

    // Populate list
    int count;
    ChitFund* funds = GetChitFunds(g_currentUserId, &count);
    for (int i = 0; i < count; i++) {
        char line[512];
        snprintf(line, sizeof(line), "[%d] %s - Rs.%.2f (%s) - %s",
            funds[i].id, funds[i].name, funds[i].amount, funds[i].date, funds[i].description);
        AppendListBox(hList, line);
    }
    free(funds);

    // Buttons
    CreateWindowA("BUTTON", "Add Chit Fund", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 325, 120, 30, g_hMainWnd, (HMENU)ID_FUND_ADD, hInst, NULL);
    CreateWindowA("BUTTON", "Delete Selected", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        155, 325, 120, 30, g_hMainWnd, (HMENU)ID_FUND_DELETE, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        290, 325, 80, 30, g_hMainWnd, (HMENU)ID_FUND_REFRESH, hInst, NULL);
    CreateWindowA("BUTTON", "Export CSV", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 365, 120, 30, g_hMainWnd, (HMENU)ID_FUND_EXPORT, hInst, NULL);
    CreateWindowA("BUTTON", "Web API", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        155, 365, 90, 30, g_hMainWnd, (HMENU)ID_FUND_BROWSER, hInst, NULL);
    CreateWindowA("BUTTON", "Proxy Settings", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        260, 365, 120, 30, g_hMainWnd, (HMENU)ID_PROXY_SAVE, hInst, NULL);
    CreateWindowA("BUTTON", "Shop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        620, 10, 60, 25, g_hMainWnd, (HMENU)ID_SHOP_BUTTON, hInst, NULL);
    CreateWindowA("BUTTON", "i", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        690, 10, 25, 25, g_hMainWnd, (HMENU)5000, hInst, NULL);
    CreateWindowA("BUTTON", "Logout", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        500, 10, 80, 25, g_hMainWnd, (HMENU)ID_FUND_LOGOUT, hInst, NULL);

    // ===== Banking Section =====
    CreateWindowA("STATIC", "--- Banking Operations ---", WS_CHILD | WS_VISIBLE,
        20, 410, 200, 18, g_hMainWnd, NULL, hInst, NULL);
    CreateWindowA("BUTTON", "Send Money", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 435, 110, 35, g_hMainWnd, (HMENU)ID_BANK_TRANSFER, hInst, NULL);
    CreateWindowA("BUTTON", "Deposit", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        145, 435, 100, 35, g_hMainWnd, (HMENU)ID_BANK_DEPOSIT, hInst, NULL);
    CreateWindowA("BUTTON", "Loans", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        260, 435, 100, 35, g_hMainWnd, (HMENU)ID_BANK_LOAN, hInst, NULL);
    CreateWindowA("BUTTON", "History", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        375, 435, 100, 35, g_hMainWnd, (HMENU)ID_BANK_TXN_HISTORY, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh Balance", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        490, 435, 120, 35, g_hMainWnd, (HMENU)ID_BANK_REFRESH, hInst, NULL);

    // User account balance display
    double userBal = GetUserBalance(g_currentUserId);
    char balStr[128];
    snprintf(balStr, sizeof(balStr), "Account Balance: $%.2f", userBal);
    CreateWindowA("STATIC", balStr, WS_CHILD | WS_VISIBLE,
        20, 480, 250, 22, g_hMainWnd, (HMENU)ID_BANK_BALANCE, hInst, NULL);
    // Also show total outstanding loans
    double totalLoan = GetTotalLoanBalance(g_currentUserId);
    char loanBalStr[128];
    snprintf(loanBalStr, sizeof(loanBalStr), "Outstanding Loans: $%.2f", totalLoan);
    CreateWindowA("STATIC", loanBalStr, WS_CHILD | WS_VISIBLE,
        280, 480, 250, 22, g_hMainWnd, (HMENU)ID_LOAN_TOTAL, hInst, NULL);

    ShowWindow(g_hMainWnd, SW_SHOW);
    return TRUE;
}

// ===== CHIT FUND WINDOW =====
LRESULT CALLBACK ChitFundProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == ID_CHIT_ADD) {
            char name[128], amount[64], desc[256];
            GetDlgItemTextA(hWnd, ID_CHIT_NAME, name, sizeof(name));
            GetDlgItemTextA(hWnd, ID_CHIT_AMOUNT, amount, sizeof(amount));
            GetDlgItemTextA(hWnd, ID_CHIT_DESC, desc, sizeof(desc));

            double amt = atof(amount);
            if (strlen(name) < 1 || amt <= 0) {
                ShowMessage("Error", "Enter valid name and amount");
                break;
            }

            // Always use direct function call for GUI operations
            if (AddChitFund(name, amt, desc, g_currentUserId)) {
                ShowMessage("Success", "Chit fund added!");
                ShowWindow(hWnd, SW_HIDE);
                CreateMainWindow(g_hInst);
            } else {
                ShowMessage("Error", "Failed to add chit fund");
            }
        } else if (id == ID_FUND_LOGOUT) {
            ShowWindow(hWnd, SW_HIDE);
            CreateLoginWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateChitFundWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = ChitFundProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "ChitFundWindow";
    RegisterClassA(&wc);

    g_hChitWnd = CreateWindowExA(0, "ChitFundWindow", "VACA - Add Chit Fund",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 500, 380,
        NULL, NULL, hInst, NULL);

    int y = 25;
    CreateWindowA("STATIC", "Add New Chit Fund", WS_CHILD | WS_VISIBLE, 160, y, 250, 28, g_hChitWnd, NULL, hInst, NULL); y+=40;
    CreateWindowA("STATIC", "Fund Name:", WS_CHILD | WS_VISIBLE, 40, y, 90, 22, g_hChitWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 140, y, 280, 26, g_hChitWnd, (HMENU)ID_CHIT_NAME, hInst, NULL); y+=35;
    CreateWindowA("STATIC", "Amount (Rs):", WS_CHILD | WS_VISIBLE, 40, y, 90, 22, g_hChitWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 140, y, 200, 26, g_hChitWnd, (HMENU)ID_CHIT_AMOUNT, hInst, NULL); y+=35;
    CreateWindowA("STATIC", "Description:", WS_CHILD | WS_VISIBLE, 40, y, 90, 22, g_hChitWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 140, y, 280, 70, g_hChitWnd, (HMENU)ID_CHIT_DESC, hInst, NULL); y+=80;
    CreateWindowA("BUTTON", "Add Fund", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 120, y, 120, 35, g_hChitWnd, (HMENU)ID_CHIT_ADD, hInst, NULL);
    CreateWindowA("BUTTON", "Back", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 260, y, 100, 35, g_hChitWnd, (HMENU)ID_FUND_LOGOUT, hInst, NULL);

    ShowWindow(g_hChitWnd, SW_SHOW);
    return TRUE;
}

// ===== PROXY SETTINGS WINDOW =====
LRESULT CALLBACK ProxyProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == ID_PROXY_SAVE) {
            char host[256], port[16];
            GetDlgItemTextA(hWnd, ID_PROXY_HOST, host, sizeof(host));
            GetDlgItemTextA(hWnd, ID_PROXY_PORT, port, sizeof(port));

            // VULN: SQL injection in proxy host field
            SaveProxyConfig(host, atoi(port), IsDlgButtonChecked(hWnd, ID_PROXY_ENABLE));

            ShowMessage("Proxy Saved", "Proxy configuration saved.\nAll API requests will be forwarded through the proxy.");
            ShowWindow(hWnd, SW_HIDE);
            // Return to the window we came from
            if (g_hMainWnd && IsWindow(g_hMainWnd)) {
                ShowWindow(g_hMainWnd, SW_SHOW);
            } else {
                CreateLoginWindow(g_hInst);
            }
        } else if (id == ID_PROXY_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            if (g_hMainWnd && IsWindow(g_hMainWnd)) {
                ShowWindow(g_hMainWnd, SW_SHOW);
            } else {
                CreateLoginWindow(g_hInst);
            }
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateProxyWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = ProxyProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "ProxyWindow";
    RegisterClassA(&wc);

    g_hProxyWnd = CreateWindowExA(0, "ProxyWindow", "VACA - Proxy Settings",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 420, 280,
        NULL, NULL, hInst, NULL);

    // Load current proxy config into fields
    char hostBuf[256] = "127.0.0.1";
    int portVal = 8080;
    BOOL enabled = FALSE;
    GetProxyHost(hostBuf, sizeof(hostBuf));
    portVal = GetProxyPort();
    enabled = IsProxyEnabled();

    int y = 20;
    CreateWindowA("STATIC", "Proxy Settings (Burp Suite)", WS_CHILD | WS_VISIBLE, 110, y, 200, 25, g_hProxyWnd, NULL, hInst, NULL); y+=40;
    CreateWindowA("STATIC", "Proxy Host:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hProxyWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", hostBuf, WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 200, 22, g_hProxyWnd, (HMENU)ID_PROXY_HOST, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "Proxy Port:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hProxyWnd, NULL, hInst, NULL);
    char portStr[16]; snprintf(portStr, sizeof(portStr), "%d", portVal);
    CreateWindowA("EDIT", portStr, WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 80, 22, g_hProxyWnd, (HMENU)ID_PROXY_PORT, hInst, NULL); y+=30;
    CreateWindowA("BUTTON", "Enable Proxy", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        130, y, 120, 25, g_hProxyWnd, (HMENU)ID_PROXY_ENABLE, hInst, NULL);
    if (enabled) SendDlgItemMessageA(g_hProxyWnd, ID_PROXY_ENABLE, BM_SETCHECK, BST_CHECKED, 0);
    y+=35;
    CreateWindowA("BUTTON", "Save && Close", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 100, y, 100, 30, g_hProxyWnd, (HMENU)ID_PROXY_SAVE, hInst, NULL);
    CreateWindowA("BUTTON", "Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 220, y, 80, 30, g_hProxyWnd, (HMENU)ID_PROXY_BACK, hInst, NULL);

    ShowWindow(g_hProxyWnd, SW_SHOW);
    return TRUE;
}

// ===== SHOP WINDOW =====
LRESULT CALLBACK ShopProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == ID_SHOP_BUY) {
            HWND hList = GetDlgItem(hWnd, ID_SHOP_LIST);
            int sel = (int)SendMessageA(hList, LB_GETCURSEL, 0, 0);
            if (sel == LB_ERR) {
                ShowMessage("Shop", "Select an item first.");
                break;
            }
            char buf[512];
            SendMessageA(hList, LB_GETTEXT, sel, (LPARAM)buf);

            // Parse item id from listbox entry: "[id] name - $price (stock: N)"
            int itemId, stock;
            char itemName[128];
            double price;
            if (sscanf(buf, "[%d] %127[^-] - $%lf (stock: %d)", &itemId, itemName, &price, &stock) < 4) {
                ShowMessage("Error", "Could not parse item.");
                break;
            }

            char qtyStr[16];
            GetDlgItemTextA(hWnd, ID_SHOP_QTY, qtyStr, sizeof(qtyStr));
            int qty = atoi(qtyStr);
            if (qty <= 0) qty = 1;

            // VULN: Purchase request sent through HTTP client (visible in Burp when proxy enabled)
            // The request goes to the local API server; proxy intercepts it if configured
            char path[2048], resp[4096] = {0};
            snprintf(path, sizeof(path), "/api/shop/purchase?item_id=%d&quantity=%d&user_id=%d",
                itemId, qty, g_currentUserId);

            BOOL purchased = FALSE;
            if (IsProxyEnabled()) {
                purchased = HttpClientRequest("GET", path, NULL, resp, sizeof(resp))
                    && strstr(resp, "\"status\":\"ok\"");
            }
            if (!purchased) {
                // Direct SQL fallback — also vulnerable
                char sql[2048];
                snprintf(sql, sizeof(sql),
                    "INSERT INTO purchases (user_id, item_id, quantity, total_price) "
                    "SELECT %d, %d, %d, (SELECT price FROM shop_items WHERE id=%d) * %d",
                    g_currentUserId, itemId, qty, itemId, qty);
                if (ExecSQL(sql) == SQLITE_OK) {
                    char stockSql[1024];
                    snprintf(stockSql, sizeof(stockSql),
                        "UPDATE shop_items SET stock = stock - %d WHERE id = %d", qty, itemId);
                    ExecSQL(stockSql);
                    purchased = TRUE;
                }
            }

            if (purchased) {
                ShowMessage("Purchase Successful",
                    "Item purchased! Check your purchases tab for details.\n"
                    "If proxy is enabled, the request was visible in Burp Suite.");
                // Refresh shop list
                SendMessageA(hWnd, WM_COMMAND, ID_SHOP_PURCHASES, 0);
                SendMessageA(hWnd, WM_COMMAND, ID_SHOP_REFRESH, 0);
            } else {
                ShowMessage("Purchase Failed", "Could not complete purchase.");
            }
        } else if (id == ID_SHOP_REFRESH) {
            // Refresh items list
            HWND hList = GetDlgItem(hWnd, ID_SHOP_LIST);
            SendMessageA(hList, LB_RESETCONTENT, 0, 0);

            char resp[32768] = {0};
            if (IsProxyEnabled()) {
                HttpClientRequest("GET", "/api/shop/items", NULL, resp, sizeof(resp));
            }

            // Direct query to populate shop items
            int rows, cols;
            char** data = QuerySQL("SELECT id, name, description, price, stock FROM shop_items ORDER BY id", &rows, &cols);
            if (data) {
                for (int i = 1; i <= rows; i++) {
                    char line[512];
                    snprintf(line, sizeof(line), "[%s] %s - $%s (stock: %s) - %s",
                        data[i*cols+0], data[i*cols+1], data[i*cols+3],
                        data[i*cols+4], data[i*cols+2]);
                    AppendListBox(hList, line);
                }
                sqlite3_free_table(data);
            }
        } else if (id == ID_SHOP_PURCHASES) {
            // Show purchase history
            HWND hList = GetDlgItem(hWnd, ID_SHOP_LIST);
            SendMessageA(hList, LB_RESETCONTENT, 0, 0);

            // VULN: SQL injection in user_id
            char sql[1024];
            snprintf(sql, sizeof(sql),
                "SELECT p.id, s.name, p.quantity, p.total_price, p.purchase_date "
                "FROM purchases p LEFT JOIN shop_items s ON p.item_id = s.id "
                "WHERE p.user_id = %d ORDER BY p.purchase_date DESC", g_currentUserId);
            int rows, cols;
            char** data = QuerySQL(sql, &rows, &cols);
            if (data) {
                for (int i = 1; i <= rows; i++) {
                    char line[512];
                    snprintf(line, sizeof(line), "[#%s] %s x%s - $%s on %s",
                        data[i*cols+0], data[i*cols+1] ? data[i*cols+1] : "Item",
                        data[i*cols+2], data[i*cols+3], data[i*cols+4] ? data[i*cols+4] : "");
                    AppendListBox(hList, line);
                }
                sqlite3_free_table(data);
            }
        } else if (id == ID_SHOP_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateMainWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateShopWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = ShopProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "ShopWindow";
    RegisterClassA(&wc);

    g_hShopWnd = CreateWindowExA(0, "ShopWindow", "VACA - Shop & Purchase",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 720, 620,
        NULL, NULL, hInst, NULL);

    CreateWindowA("STATIC", "Available Items", WS_CHILD | WS_VISIBLE,
        20, 12, 200, 22, g_hShopWnd, NULL, hInst, NULL);

    // Items list
    HWND hList = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
        20, 38, 660, 280, g_hShopWnd, (HMENU)ID_SHOP_LIST, hInst, NULL);

    // Quantity
    CreateWindowA("STATIC", "Quantity:", WS_CHILD | WS_VISIBLE,
        20, 330, 70, 22, g_hShopWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "1", WS_CHILD | WS_VISIBLE | WS_BORDER,
        90, 330, 80, 26, g_hShopWnd, (HMENU)ID_SHOP_QTY, hInst, NULL);

    // Buttons
    CreateWindowA("BUTTON", "Purchase Selected", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        190, 328, 140, 30, g_hShopWnd, (HMENU)ID_SHOP_BUY, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh Items", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        340, 328, 120, 30, g_hShopWnd, (HMENU)ID_SHOP_REFRESH, hInst, NULL);
    CreateWindowA("BUTTON", "Purchase History", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 370, 140, 30, g_hShopWnd, (HMENU)ID_SHOP_PURCHASES, hInst, NULL);
    CreateWindowA("BUTTON", "Back to Main", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        480, 370, 110, 30, g_hShopWnd, (HMENU)ID_SHOP_BACK, hInst, NULL);

    // Populate items
    int rows, cols;
    char** data = QuerySQL("SELECT id, name, description, price, stock FROM shop_items ORDER BY id", &rows, &cols);
    if (data) {
        for (int i = 1; i <= rows; i++) {
            char line[512];
            snprintf(line, sizeof(line), "[%s] %s - $%s (stock: %s) - %s",
                data[i*cols+0], data[i*cols+1], data[i*cols+3],
                data[i*cols+4], data[i*cols+2]);
            AppendListBox(hList, line);
        }
        sqlite3_free_table(data);
    }

    ShowWindow(g_hShopWnd, SW_SHOW);
    return TRUE;
}

// ===== TRANSFER WINDOW (Account-to-Account Transfer) =====
LRESULT CALLBACK TransferProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);

        if (id == ID_TRANSFER_SEARCH_BTN) {
            // Search for users by username
            char query[64];
            GetDlgItemTextA(hWnd, ID_TRANSFER_SEARCH, query, sizeof(query));

            if (strlen(query) < 1) {
                ShowMessage("Search", "Enter a username to search");
                break;
            }

            HWND hResults = GetDlgItem(hWnd, ID_TRANSFER_SEARCH_RESULTS);
            SendMessageA(hResults, LB_RESETCONTENT, 0, 0);

            int ids[50];
            char names[50][64];
            int count = SearchUsers(query, ids, names, 50);

            if (count == 0) {
                AppendListBox(hResults, "(No users found)");
            } else {
                for (int i = 0; i < count; i++) {
                    char line[128];
                    snprintf(line, sizeof(line), "[ID:%d] %s", ids[i], names[i]);
                    AppendListBox(hResults, line);
                }
            }

        } else if (id == ID_TRANSFER_SEND) {
            // Get recipient from search results selection
            HWND hResults = GetDlgItem(hWnd, ID_TRANSFER_SEARCH_RESULTS);
            int sel = (int)SendMessageA(hResults, LB_GETCURSEL, 0, 0);
            if (sel == LB_ERR) {
                ShowMessage("Error", "Search and select a recipient first");
                break;
            }

            char buf[256];
            SendMessageA(hResults, LB_GETTEXT, sel, (LPARAM)buf);

            int toUserId;
            char toUsername[64];
            if (sscanf(buf, "[ID:%d] %63s", &toUserId, toUsername) < 2) {
                ShowMessage("Error", "Select a valid recipient from the list");
                break;
            }

            char amtStr[32], desc[256];
            GetDlgItemTextA(hWnd, ID_TRANSFER_AMOUNT, amtStr, sizeof(amtStr));
            GetDlgItemTextA(hWnd, ID_TRANSFER_DESC, desc, sizeof(desc));

            double amount = atof(amtStr);
            if (amount <= 0) {
                ShowMessage("Error", "Enter a valid amount greater than 0");
                break;
            }

            // VULN: No confirmation dialog — one-click transfer
            // VULN: No 2FA, no OTP verification
            // VULN: Amount and description passed directly — SQL injection in TransferMoney

            BOOL transferred = FALSE;

            // VULN: When proxy is enabled, request is visible in Burp Suite
            if (IsProxyEnabled()) {
                char path[2048], resp[4096] = {0};
                snprintf(path, sizeof(path),
                    "/api/transfer?from=%d&to=%s&amount=%s&desc=%s",
                    g_currentUserId, toUsername, amtStr, desc);
                transferred = HttpClientRequest("GET", path, NULL, resp, sizeof(resp))
                    && strstr(resp, "\"status\":\"ok\"");
            }

            if (!transferred) {
                // Direct function call fallback
                transferred = TransferMoney(g_currentUserId, toUsername, amount, desc);
            }

            if (transferred) {
                // Update balance display
                double newBal = GetUserBalance(g_currentUserId);
                char balStr[64];
                snprintf(balStr, sizeof(balStr), "Balance: $%.2f", newBal);
                SetDlgItemTextA(hWnd, ID_TRANSFER_BALANCE, balStr);

                char msg[512];
                snprintf(msg, sizeof(msg), "Successfully sent $%.2f to %s!", amount, toUsername);
                ShowMessage("Transfer Complete", msg);
            } else {
                ShowMessage("Transfer Failed",
                    "Could not complete transfer.\n"
                    "Check that the recipient exists and you have sufficient balance.\n"
                    "Hint: Try SQL injection in the amount field!");
            }

        } else if (id == ID_TRANSFER_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateMainWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateTransferWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = TransferProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "TransferWindow";
    RegisterClassA(&wc);

    g_hTransferWnd = CreateWindowExA(0, "TransferWindow", "VACA - Send Money",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 650, 560,
        NULL, NULL, hInst, NULL);

    int y = 20;
    CreateWindowA("STATIC", "Account-to-Account Transfer", WS_CHILD | WS_VISIBLE,
        200, y, 300, 28, g_hTransferWnd, NULL, hInst, NULL); y += 40;

    // Balance display
    double bal = GetUserBalance(g_currentUserId);
    char balStr[64];
    snprintf(balStr, sizeof(balStr), "Your Balance: $%.2f", bal);
    CreateWindowA("STATIC", balStr, WS_CHILD | WS_VISIBLE,
        30, y, 250, 22, g_hTransferWnd, (HMENU)ID_TRANSFER_BALANCE, hInst, NULL); y += 35;

    // VULN: Recipient search — exposes all usernames (information disclosure)
    CreateWindowA("STATIC", "Search Recipient:", WS_CHILD | WS_VISIBLE,
        30, y, 120, 20, g_hTransferWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER,
        160, y, 250, 24, g_hTransferWnd, (HMENU)ID_TRANSFER_SEARCH, hInst, NULL);
    CreateWindowA("BUTTON", "Search", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        420, y-1, 80, 26, g_hTransferWnd, (HMENU)ID_TRANSFER_SEARCH_BTN, hInst, NULL); y += 32;

    // Search results list
    CreateWindowA("STATIC", "Select recipient:", WS_CHILD | WS_VISIBLE,
        30, y, 120, 20, g_hTransferWnd, NULL, hInst, NULL); y += 20;
    HWND hResults = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL,
        30, y, 580, 140, g_hTransferWnd, (HMENU)ID_TRANSFER_SEARCH_RESULTS, hInst, NULL); y += 150;

    // Amount
    CreateWindowA("STATIC", "Amount ($):", WS_CHILD | WS_VISIBLE,
        30, y, 100, 20, g_hTransferWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER,
        130, y, 200, 24, g_hTransferWnd, (HMENU)ID_TRANSFER_AMOUNT, hInst, NULL); y += 32;

    // Description/Reference
    CreateWindowA("STATIC", "Reference:", WS_CHILD | WS_VISIBLE,
        30, y, 100, 20, g_hTransferWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "Bank transfer", WS_CHILD | WS_VISIBLE | WS_BORDER,
        130, y, 350, 24, g_hTransferWnd, (HMENU)ID_TRANSFER_DESC, hInst, NULL); y += 38;

    // Buttons
    CreateWindowA("BUTTON", "Send Money", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        160, y, 130, 35, g_hTransferWnd, (HMENU)ID_TRANSFER_SEND, hInst, NULL);
    CreateWindowA("BUTTON", "Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        320, y, 100, 35, g_hTransferWnd, (HMENU)ID_TRANSFER_BACK, hInst, NULL); y += 45;

    // VULN disclosure note
    CreateWindowA("STATIC", "VULN: No security checks - try SQL injection! Proxy: enabled for Burp interception", WS_CHILD | WS_VISIBLE,
        60, y, 500, 20, g_hTransferWnd, NULL, hInst, NULL);

    ShowWindow(g_hTransferWnd, SW_SHOW);
    return TRUE;
}

// ===== TRANSACTION HISTORY WINDOW =====
LRESULT CALLBACK TransactionProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static char currentFilter[16] = "all";

    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);

        if (id == ID_TXN_ALL) {
            strcpy(currentFilter, "all");
            // Refresh
            SendMessageA(hWnd, WM_COMMAND, ID_TXN_SENT, 0);
        } else if (id == ID_TXN_SENT) {
            strcpy(currentFilter, "sent");
        } else if (id == ID_TXN_RECEIVED) {
            strcpy(currentFilter, "received");
        }

        if (id == ID_TXN_ALL || id == ID_TXN_SENT || id == ID_TXN_RECEIVED) {
            HWND hList = GetDlgItem(hWnd, ID_TXN_LIST);
            SendMessageA(hList, LB_RESETCONTENT, 0, 0);

            // Update balance
            double bal = GetUserBalance(g_currentUserId);
            char balStr[64];
            snprintf(balStr, sizeof(balStr), "Balance: $%.2f", bal);
            SetDlgItemTextA(hWnd, ID_TXN_BALANCE, balStr);

            int count;
            TransferRecord* transfers = GetUserTransfers(g_currentUserId, &count, currentFilter);

            if (!transfers || count == 0) {
                AppendListBox(hList, "(No transactions found)");
            } else {
                for (int i = 0; i < count; i++) {
                    char line[512];
                    if (transfers[i].fromUserId == g_currentUserId) {
                        // Sent money
                        snprintf(line, sizeof(line), "[#%d] SENT to %s - $%.2f on %s - %s",
                            transfers[i].id,
                            transfers[i].toUsername,
                            transfers[i].amount,
                            transfers[i].timestamp,
                            transfers[i].description);
                    } else {
                        // Received money
                        snprintf(line, sizeof(line), "[#%d] RECEIVED from %s - $%.2f on %s - %s",
                            transfers[i].id,
                            transfers[i].fromUsername,
                            transfers[i].amount,
                            transfers[i].timestamp,
                            transfers[i].description);
                    }
                    AppendListBox(hList, line);
                }
            }
            free(transfers);
        }

        if (id == ID_TXN_EXPORT) {
            // VULN: CSV injection via description field
            if (ExportTransfersCSV(g_currentUserId)) {
                ShowMessage("Exported", "Transactions exported to Desktop\\VulnBank_Transactions.csv\nOpen in Excel to test CSV injection!");
            } else {
                ShowMessage("Error", "Export failed");
            }
        } else if (id == ID_TXN_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateMainWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateTransactionWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = TransactionProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "TransactionWindow";
    RegisterClassA(&wc);

    g_hTxnWnd = CreateWindowExA(0, "TransactionWindow", "VACA - Transaction History",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 780, 620,
        NULL, NULL, hInst, NULL);

    int y = 20;
    CreateWindowA("STATIC", "Transaction History", WS_CHILD | WS_VISIBLE,
        280, y, 250, 28, g_hTxnWnd, NULL, hInst, NULL); y += 35;

    // Balance display
    double bal = GetUserBalance(g_currentUserId);
    char balStr[64];
    snprintf(balStr, sizeof(balStr), "Current Balance: $%.2f", bal);
    CreateWindowA("STATIC", balStr, WS_CHILD | WS_VISIBLE,
        20, y, 300, 22, g_hTxnWnd, (HMENU)ID_TXN_BALANCE, hInst, NULL); y += 32;

    // Filter buttons
    CreateWindowA("BUTTON", "All", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, y, 80, 28, g_hTxnWnd, (HMENU)ID_TXN_ALL, hInst, NULL);
    CreateWindowA("BUTTON", "Sent", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        110, y, 80, 28, g_hTxnWnd, (HMENU)ID_TXN_SENT, hInst, NULL);
    CreateWindowA("BUTTON", "Received", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        200, y, 90, 28, g_hTxnWnd, (HMENU)ID_TXN_RECEIVED, hInst, NULL);
    CreateWindowA("BUTTON", "Export CSV", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        450, y, 110, 28, g_hTxnWnd, (HMENU)ID_TXN_EXPORT, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        570, y, 80, 28, g_hTxnWnd, (HMENU)ID_TXN_SENT, hInst, NULL); y += 38;

    // Transactions list
    HWND hList = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL,
        20, y, 720, 340, g_hTxnWnd, (HMENU)ID_TXN_LIST, hInst, NULL); y += 350;

    CreateWindowA("BUTTON", "Back to Main", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        310, y, 140, 35, g_hTxnWnd, (HMENU)ID_TXN_BACK, hInst, NULL);

    // Load initial data
    int count;
    TransferRecord* transfers = GetUserTransfers(g_currentUserId, &count, "all");
    if (!transfers || count == 0) {
        AppendListBox(hList, "(No transactions yet. Use Send Money to make a transfer.)");
    } else {
        for (int i = 0; i < count; i++) {
            char line[512];
            if (transfers[i].fromUserId == g_currentUserId) {
                snprintf(line, sizeof(line), "[#%d] SENT to %s - $%.2f on %s - %s",
                    transfers[i].id,
                    transfers[i].toUsername,
                    transfers[i].amount,
                    transfers[i].timestamp,
                    transfers[i].description);
            } else {
                snprintf(line, sizeof(line), "[#%d] RECEIVED from %s - $%.2f on %s - %s",
                    transfers[i].id,
                    transfers[i].fromUsername,
                    transfers[i].amount,
                    transfers[i].timestamp,
                    transfers[i].description);
            }
            AppendListBox(hList, line);
        }
    }
    free(transfers);

    ShowWindow(g_hTxnWnd, SW_SHOW);
    return TRUE;
}

// ===== DEPOSIT WINDOW =====
LRESULT CALLBACK DepositProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);

        if (id == ID_DEPOSIT_CONFIRM) {
            char amtStr[32], method[128];
            GetDlgItemTextA(hWnd, ID_DEPOSIT_AMOUNT, amtStr, sizeof(amtStr));
            GetDlgItemTextA(hWnd, ID_DEPOSIT_METHOD, method, sizeof(method));

            double amount = atof(amtStr);
            if (amount == 0) {
                ShowMessage("Error", "Enter a valid deposit amount");
                break;
            }

            // VULN: No validation on amount — negative amounts withdraw money
            // VULN: No source verification — just accepts any method string

            BOOL deposited = FALSE;

            // VULN: When proxy is enabled, deposit request is visible in Burp Suite
            if (IsProxyEnabled()) {
                char path[2048], resp[4096] = {0};
                snprintf(path, sizeof(path),
                    "/api/deposit?user_id=%d&amount=%s&method=%s",
                    g_currentUserId, amtStr, method[0] ? method : "cash");
                deposited = HttpClientRequest("GET", path, NULL, resp, sizeof(resp))
                    && strstr(resp, "\"status\":\"ok\"");
            }

            if (!deposited) {
                deposited = DepositMoney(g_currentUserId, amount, method[0] ? method : "cash");
            }

            if (deposited) {
                double newBal = GetUserBalance(g_currentUserId);
                char balStr[64];
                snprintf(balStr, sizeof(balStr), "Balance: $%.2f", newBal);
                SetDlgItemTextA(hWnd, ID_DEPOSIT_BALANCE, balStr);

                char msg[256];
                if (amount > 0) {
                    snprintf(msg, sizeof(msg), "Deposited $%.2f successfully!\nNew balance: $%.2f", amount, newBal);
                } else {
                    snprintf(msg, sizeof(msg), "Withdrew $%.2f (negative deposit).\nNew balance: $%.2f", -amount, newBal);
                }
                ShowMessage("Deposit Complete", msg);
            } else {
                ShowMessage("Error", "Deposit failed");
            }

        } else if (id == ID_DEPOSIT_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateMainWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateDepositWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = DepositProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "DepositWindow";
    RegisterClassA(&wc);

    g_hDepositWnd = CreateWindowExA(0, "DepositWindow", "VACA - Deposit / Add Funds",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 520, 420,
        NULL, NULL, hInst, NULL);

    int y = 25;
    CreateWindowA("STATIC", "Deposit Funds", WS_CHILD | WS_VISIBLE,
        180, y, 250, 28, g_hDepositWnd, NULL, hInst, NULL); y += 40;

    // Balance display
    double bal = GetUserBalance(g_currentUserId);
    char balStr[64];
    snprintf(balStr, sizeof(balStr), "Current Balance: $%.2f", bal);
    CreateWindowA("STATIC", balStr, WS_CHILD | WS_VISIBLE,
        40, y, 300, 22, g_hDepositWnd, (HMENU)ID_DEPOSIT_BALANCE, hInst, NULL); y += 35;

    // Amount
    CreateWindowA("STATIC", "Amount ($):", WS_CHILD | WS_VISIBLE,
        40, y, 100, 22, g_hDepositWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "100.00", WS_CHILD | WS_VISIBLE | WS_BORDER,
        150, y, 200, 26, g_hDepositWnd, (HMENU)ID_DEPOSIT_AMOUNT, hInst, NULL); y += 35;

    // Deposit method
    CreateWindowA("STATIC", "Method:", WS_CHILD | WS_VISIBLE,
        40, y, 100, 22, g_hDepositWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "cash", WS_CHILD | WS_VISIBLE | WS_BORDER,
        150, y, 200, 26, g_hDepositWnd, (HMENU)ID_DEPOSIT_METHOD, hInst, NULL); y += 35;

    // Note about negative amounts
    CreateWindowA("STATIC", "Tip: Enter a negative amount to withdraw cash! (Proxy routes through Burp)", WS_CHILD | WS_VISIBLE,
        40, y, 420, 20, g_hDepositWnd, (HMENU)ID_DEPOSIT_NOTE, hInst, NULL); y += 32;

    // Buttons
    CreateWindowA("BUTTON", "Deposit", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        130, y, 120, 35, g_hDepositWnd, (HMENU)ID_DEPOSIT_CONFIRM, hInst, NULL);
    CreateWindowA("BUTTON", "Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        270, y, 100, 35, g_hDepositWnd, (HMENU)ID_DEPOSIT_BACK, hInst, NULL); y += 45;

    // Vulnerability hint
    CreateWindowA("STATIC", "VULN: Negative amounts withdraw money! SQL injection in amount field!", WS_CHILD | WS_VISIBLE,
        60, y, 420, 20, g_hDepositWnd, NULL, hInst, NULL);

    ShowWindow(g_hDepositWnd, SW_SHOW);
    return TRUE;
}

// ===== LOAN WINDOW =====
LRESULT CALLBACK LoanProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wParam);

        if (id == ID_LOAN_APPLY) {
            char amtStr[32], purpose[256], interestStr[32];
            GetDlgItemTextA(hWnd, ID_LOAN_AMOUNT, amtStr, sizeof(amtStr));
            GetDlgItemTextA(hWnd, ID_LOAN_PURPOSE, purpose, sizeof(purpose));
            GetDlgItemTextA(hWnd, ID_LOAN_INTEREST, interestStr, sizeof(interestStr));

            double amount = atof(amtStr);
            double interestRate = atof(interestStr);

            if (amount <= 0) {
                ShowMessage("Error", "Enter a valid loan amount greater than 0");
                break;
            }
            if (interestRate < 0) {
                ShowMessage("Error", "Interest rate cannot be negative");
                break;
            }

            // VULN: User sets own interest rate — can set 0% for free money
            // VULN: No credit check, no income verification

            BOOL applied = FALSE;

            // VULN: When proxy is enabled, loan request is visible in Burp Suite
            if (IsProxyEnabled()) {
                char path[2048], resp[4096] = {0};
                snprintf(path, sizeof(path),
                    "/api/loans/apply?user_id=%d&amount=%s&interest=%s&purpose=%s",
                    g_currentUserId, amtStr, interestStr, purpose);
                applied = HttpClientRequest("GET", path, NULL, resp, sizeof(resp))
                    && strstr(resp, "\"status\":\"ok\"");
            }

            if (!applied) {
                applied = ApplyForLoan(g_currentUserId, amount, interestRate, purpose);
            }

            if (applied) {
                ShowMessage("Loan Applied",
                    "Loan application submitted!\n\n"
                    "VULN: You can approve your own loan from the list below!\n"
                    "VULN: You set your own interest rate!");
                // Refresh loan list
                SendMessageA(hWnd, WM_COMMAND, ID_LOAN_REFRESH, 0);
            } else {
                ShowMessage("Error", "Loan application failed");
            }

        } else if (id == ID_LOAN_REFRESH) {
            HWND hList = GetDlgItem(hWnd, ID_LOAN_LIST);
            SendMessageA(hList, LB_RESETCONTENT, 0, 0);

            // Update balance
            double bal = GetUserBalance(g_currentUserId);
            char balStr[64];
            snprintf(balStr, sizeof(balStr), "Balance: $%.2f", bal);
            SetDlgItemTextA(hWnd, ID_LOAN_BALANCE, balStr);

            // Update total loan balance
            double totalLoan = GetTotalLoanBalance(g_currentUserId);
            char loanStr[64];
            snprintf(loanStr, sizeof(loanStr), "Total Outstanding: $%.2f", totalLoan);
            SetDlgItemTextA(hWnd, ID_LOAN_TOTAL, loanStr);

            int count;
            LoanRecord* loans = GetUserLoans(g_currentUserId, &count);

            if (!loans || count == 0) {
                AppendListBox(hList, "(No loan applications yet)");
            } else {
                for (int i = 0; i < count; i++) {
                    char line[512];
                    snprintf(line, sizeof(line), "[#%d] $%.2f at %.1f%% - %s (%s) - %s",
                        loans[i].id,
                        loans[i].amount,
                        loans[i].interestRate,
                        loans[i].status,
                        loans[i].purpose,
                        loans[i].appliedDate);
                    AppendListBox(hList, line);
                }
            }
            free(loans);

        } else if (id == ID_LOAN_APPROVE) {
            HWND hList = GetDlgItem(hWnd, ID_LOAN_LIST);
            int sel = (int)SendMessageA(hList, LB_GETCURSEL, 0, 0);
            if (sel == LB_ERR) {
                ShowMessage("Error", "Select a loan application from the list first");
                break;
            }

            char buf[256];
            SendMessageA(hList, LB_GETTEXT, sel, (LPARAM)buf);
            int loanId;
            if (sscanf(buf, "[#%d]", &loanId) == 1) {
                // VULN: Any user can approve their own loans — no admin check
                BOOL approved = FALSE;

                if (IsProxyEnabled()) {
                    char path[2048], resp[4096] = {0};
                    snprintf(path, sizeof(path),
                        "/api/loans/approve?loan_id=%d", loanId);
                    approved = HttpClientRequest("GET", path, NULL, resp, sizeof(resp))
                        && strstr(resp, "\"status\":\"ok\"");
                }

                if (!approved) {
                    approved = ApproveLoan(loanId);
                }

                if (approved) {
                    double newBal = GetUserBalance(g_currentUserId);
                    ShowMessage("Loan Approved",
                        "Loan approved and funds disbursed!\n\n"
                        "VULN: You approved your own loan — no admin needed!");
                    // Refresh
                    SendMessageA(hWnd, WM_COMMAND, ID_LOAN_REFRESH, 0);
                } else {
                    ShowMessage("Error", "Failed to approve loan");
                }
            } else {
                ShowMessage("Error", "Could not parse loan ID");
            }

        } else if (id == ID_LOAN_BACK) {
            ShowWindow(hWnd, SW_HIDE);
            CreateMainWindow(g_hInst);
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        PostQuitMessage(0);
        break;
    }
    return DefWindowProcA(hWnd, msg, wParam, lParam);
}

BOOL CreateLoanWindow(HINSTANCE hInst) {
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = LoanProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW+1);
    wc.lpszClassName = "LoanWindow";
    RegisterClassA(&wc);

    g_hLoanWnd = CreateWindowExA(0, "LoanWindow", "VACA - Loan Management",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_SIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 720, 680,
        NULL, NULL, hInst, NULL);

    int y = 20;
    CreateWindowA("STATIC", "Loan Management", WS_CHILD | WS_VISIBLE,
        260, y, 250, 28, g_hLoanWnd, NULL, hInst, NULL); y += 35;

    // Balance display
    double bal = GetUserBalance(g_currentUserId);
    char balStr[64];
    snprintf(balStr, sizeof(balStr), "Current Balance: $%.2f", bal);
    CreateWindowA("STATIC", balStr, WS_CHILD | WS_VISIBLE,
        20, y, 300, 22, g_hLoanWnd, (HMENU)ID_LOAN_BALANCE, hInst, NULL);

    double totalLoan = GetTotalLoanBalance(g_currentUserId);
    char loanStr[64];
    snprintf(loanStr, sizeof(loanStr), "Outstanding Loans: $%.2f", totalLoan);
    CreateWindowA("STATIC", loanStr, WS_CHILD | WS_VISIBLE,
        350, y, 300, 22, g_hLoanWnd, (HMENU)ID_LOAN_TOTAL, hInst, NULL); y += 32;

    // Apply for loan section
    CreateWindowA("STATIC", "--- Apply for a New Loan ---", WS_CHILD | WS_VISIBLE,
        200, y, 250, 22, g_hLoanWnd, NULL, hInst, NULL); y += 28;

    CreateWindowA("STATIC", "Amount ($):", WS_CHILD | WS_VISIBLE,
        40, y, 110, 22, g_hLoanWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "1000", WS_CHILD | WS_VISIBLE | WS_BORDER,
        160, y, 180, 26, g_hLoanWnd, (HMENU)ID_LOAN_AMOUNT, hInst, NULL); y += 32;

    CreateWindowA("STATIC", "Interest Rate (%):", WS_CHILD | WS_VISIBLE,
        40, y, 110, 22, g_hLoanWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "5.0", WS_CHILD | WS_VISIBLE | WS_BORDER,
        160, y, 100, 26, g_hLoanWnd, (HMENU)ID_LOAN_INTEREST, hInst, NULL);
    CreateWindowA("STATIC", "VULN: Set 0% for free money!", WS_CHILD | WS_VISIBLE,
        270, y, 220, 22, g_hLoanWnd, NULL, hInst, NULL); y += 32;

    CreateWindowA("STATIC", "Purpose:", WS_CHILD | WS_VISIBLE,
        40, y, 110, 22, g_hLoanWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "Personal expenses", WS_CHILD | WS_VISIBLE | WS_BORDER,
        160, y, 400, 26, g_hLoanWnd, (HMENU)ID_LOAN_PURPOSE, hInst, NULL); y += 35;

    CreateWindowA("BUTTON", "Apply for Loan", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        260, y, 140, 32, g_hLoanWnd, (HMENU)ID_LOAN_APPLY, hInst, NULL); y += 42;

    // Loan list section
    CreateWindowA("STATIC", "--- Your Loan Applications ---", WS_CHILD | WS_VISIBLE,
        200, y, 250, 22, g_hLoanWnd, NULL, hInst, NULL); y += 25;

    HWND hList = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL,
        20, y, 660, 230, g_hLoanWnd, (HMENU)ID_LOAN_LIST, hInst, NULL); y += 240;

    // Action buttons
    CreateWindowA("BUTTON", "Approve Selected", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        120, y, 140, 32, g_hLoanWnd, (HMENU)ID_LOAN_APPROVE, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        280, y, 100, 32, g_hLoanWnd, (HMENU)ID_LOAN_REFRESH, hInst, NULL);
    CreateWindowA("BUTTON", "Back to Main", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        400, y, 140, 32, g_hLoanWnd, (HMENU)ID_LOAN_BACK, hInst, NULL); y += 40;

    // Vulnerability hint
    CreateWindowA("STATIC", "VULN: Approve your own loans! Set 0%% interest! Proxy routes through Burp! SQL injectable!", WS_CHILD | WS_VISIBLE,
        60, y, 620, 20, g_hLoanWnd, NULL, hInst, NULL);

    // Load initial data
    int count;
    LoanRecord* loans = GetUserLoans(g_currentUserId, &count);
    if (!loans || count == 0) {
        AppendListBox(hList, "(No loan applications yet)");
    } else {
        for (int i = 0; i < count; i++) {
            char line[512];
            snprintf(line, sizeof(line), "[#%d] $%.2f at %.1f%% - %s (%s) - %s",
                loans[i].id,
                loans[i].amount,
                loans[i].interestRate,
                loans[i].status,
                loans[i].purpose,
                loans[i].appliedDate);
            AppendListBox(hList, line);
        }
    }
    free(loans);

    ShowWindow(g_hLoanWnd, SW_SHOW);
    return TRUE;
}