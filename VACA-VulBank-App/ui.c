#include "ui.h"
#include "database.h"
#include "auth.h"
#include "chitfund.h"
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
                g_currentUserId = 1;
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
        } else if (id == ID_FUND_REFRESH || id == 3009) {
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
        CW_USEDEFAULT, CW_USEDEFAULT, 600, 560,
        NULL, NULL, hInst, NULL);

    // User info
    char title[128];
    snprintf(title, sizeof(title), "Welcome, %s (ID: %d)", g_currentUser, g_currentUserId);
    CreateWindowA("STATIC", title, WS_CHILD | WS_VISIBLE, 20, 10, 300, 25, g_hMainWnd, NULL, hInst, NULL);

    // Balance
    double total = GetTotalChitFunds(g_currentUserId);
    char bal[128];
    snprintf(bal, sizeof(bal), "Total Balance: %.2f", total);
    CreateWindowA("STATIC", bal, WS_CHILD | WS_VISIBLE, 20, 35, 200, 20, g_hMainWnd, (HMENU)ID_FUND_BALANCE, hInst, NULL);

    // ChitFund list
    CreateWindowA("STATIC", "Your Chit Funds:", WS_CHILD | WS_VISIBLE, 20, 65, 200, 20, g_hMainWnd, NULL, hInst, NULL);
    HWND hList = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
        20, 85, 440, 200, g_hMainWnd, (HMENU)ID_FUND_LIST, hInst, NULL);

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
        20, 300, 120, 30, g_hMainWnd, (HMENU)ID_FUND_ADD, hInst, NULL);
    CreateWindowA("BUTTON", "Delete Selected", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        150, 300, 120, 30, g_hMainWnd, (HMENU)ID_FUND_DELETE, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        280, 300, 80, 30, g_hMainWnd, (HMENU)ID_FUND_REFRESH, hInst, NULL);
    CreateWindowA("BUTTON", "Export CSV", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 340, 120, 30, g_hMainWnd, (HMENU)ID_FUND_EXPORT, hInst, NULL);
    CreateWindowA("BUTTON", "Web API", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        150, 340, 90, 30, g_hMainWnd, (HMENU)ID_FUND_BROWSER, hInst, NULL);
    CreateWindowA("BUTTON", "Proxy Settings", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        250, 340, 120, 30, g_hMainWnd, (HMENU)ID_PROXY_SAVE, hInst, NULL);
    CreateWindowA("BUTTON", "Shop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        440, 10, 50, 25, g_hMainWnd, (HMENU)ID_SHOP_BUTTON, hInst, NULL);
    CreateWindowA("BUTTON", "i", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        500, 10, 25, 25, g_hMainWnd, (HMENU)5000, hInst, NULL);
    CreateWindowA("BUTTON", "Logout", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        350, 10, 80, 25, g_hMainWnd, (HMENU)ID_FUND_LOGOUT, hInst, NULL);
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
        CW_USEDEFAULT, CW_USEDEFAULT, 400, 300,
        NULL, NULL, hInst, NULL);

    int y = 20;
    CreateWindowA("STATIC", "Add New Chit Fund", WS_CHILD | WS_VISIBLE, 120, y, 200, 25, g_hChitWnd, NULL, hInst, NULL); y+=35;
    CreateWindowA("STATIC", "Fund Name:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hChitWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 200, 22, g_hChitWnd, (HMENU)ID_CHIT_NAME, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "Amount (Rs):", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hChitWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 200, 22, g_hChitWnd, (HMENU)ID_CHIT_AMOUNT, hInst, NULL); y+=30;
    CreateWindowA("STATIC", "Description:", WS_CHILD | WS_VISIBLE, 40, y, 80, 20, g_hChitWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 130, y, 200, 60, g_hChitWnd, (HMENU)ID_CHIT_DESC, hInst, NULL); y+=70;
    CreateWindowA("BUTTON", "Add Fund", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 100, y, 100, 30, g_hChitWnd, (HMENU)ID_CHIT_ADD, hInst, NULL);
    CreateWindowA("BUTTON", "Back", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 220, y, 80, 30, g_hChitWnd, (HMENU)ID_FUND_LOGOUT, hInst, NULL);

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
        CW_USEDEFAULT, CW_USEDEFAULT, 580, 520,
        NULL, NULL, hInst, NULL);

    CreateWindowA("STATIC", "Available Items", WS_CHILD | WS_VISIBLE,
        20, 10, 200, 20, g_hShopWnd, NULL, hInst, NULL);

    // Items list
    HWND hList = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
        20, 35, 460, 200, g_hShopWnd, (HMENU)ID_SHOP_LIST, hInst, NULL);

    // Quantity
    CreateWindowA("STATIC", "Quantity:", WS_CHILD | WS_VISIBLE,
        20, 245, 60, 20, g_hShopWnd, NULL, hInst, NULL);
    CreateWindowA("EDIT", "1", WS_CHILD | WS_VISIBLE | WS_BORDER,
        80, 245, 60, 22, g_hShopWnd, (HMENU)ID_SHOP_QTY, hInst, NULL);

    // Buttons
    CreateWindowA("BUTTON", "Purchase Selected", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        160, 245, 130, 25, g_hShopWnd, (HMENU)ID_SHOP_BUY, hInst, NULL);
    CreateWindowA("BUTTON", "Refresh Items", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        300, 245, 100, 25, g_hShopWnd, (HMENU)ID_SHOP_REFRESH, hInst, NULL);
    CreateWindowA("BUTTON", "Purchase History", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 280, 130, 25, g_hShopWnd, (HMENU)ID_SHOP_PURCHASES, hInst, NULL);
    CreateWindowA("BUTTON", "Back to Main", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        380, 280, 100, 25, g_hShopWnd, (HMENU)ID_SHOP_BACK, hInst, NULL);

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