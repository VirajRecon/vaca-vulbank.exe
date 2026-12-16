#include "database.h"
#include "registry_vuln.h"
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

static sqlite3* db = NULL;

BOOL InitDatabase() {
    char dbPath[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, dbPath);
    strcat(dbPath, "\\VulnBank");
    CreateDirectoryA(dbPath, NULL);
    strcat(dbPath, "\\vulnbank.db");
    sqlite3_open(dbPath, &db);

    ExecSQL("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT, role TEXT, credit_card TEXT, cvv TEXT, expiry TEXT, card_holder TEXT, balance REAL)");
    ExecSQL("CREATE TABLE IF NOT EXISTS transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER, type TEXT, amount REAL, description TEXT, timestamp DATETIME)");
    ExecSQL("CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT)");
    ExecSQL("CREATE TABLE IF NOT EXISTS chitfunds (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, amount REAL, date TEXT, description TEXT, user_id INTEGER)");
    ExecSQL("CREATE TABLE IF NOT EXISTS shop_items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, description TEXT, price REAL, stock INTEGER, image_url TEXT)");
    ExecSQL("CREATE TABLE IF NOT EXISTS purchases (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, item_id INTEGER, quantity INTEGER, total_price REAL, purchase_date DATETIME DEFAULT (datetime('now')))");
    ExecSQL("CREATE TABLE IF NOT EXISTS transfers (id INTEGER PRIMARY KEY AUTOINCREMENT, from_user_id INTEGER, to_user_id INTEGER, amount REAL, description TEXT, timestamp DATETIME DEFAULT (datetime('now')))");
    ExecSQL("CREATE TABLE IF NOT EXISTS loans (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, amount REAL, interest_rate REAL, status TEXT DEFAULT 'pending', purpose TEXT, applied_date DATETIME DEFAULT (datetime('now')), approved_date DATETIME, total_repayable REAL)");
    ExecSQL("INSERT OR IGNORE INTO config VALUES ('master_lock', 'false')");
    ExecSQL("INSERT OR IGNORE INTO config VALUES ('api_key', 'sk_test_4eC39HqLyjWDarjtT1zdp7dc')");
    ExecSQL("INSERT OR IGNORE INTO config VALUES ('docker_config', '{\"image\":\"vulnbank:latest\",\"env\":[\"DB_PASS=root\"]}')");

    // Seed shop items
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (1, 'Gaming Laptop', 'High-performance gaming laptop with RTX 4070', 1299.99, 10, 'gaming_laptop.png')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (2, 'Wireless Mouse', 'Ergonomic wireless mouse with 6 buttons', 49.99, 50, 'mouse.png')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (3, 'Mechanical Keyboard', 'RGB mechanical keyboard with blue switches', 89.99, 30, 'keyboard.png')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (4, 'USB-C Hub', '7-in-1 USB-C hub with HDMI and PD charging', 34.99, 100, 'usb_hub.png')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (5, '=CMD|''/C calc''!A0', 'CSV injection test item', 0.01, 1, '')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (6, 'Noise Cancelling Headphones', 'Bluetooth headphones with ANC', 199.99, 20, 'headphones.png')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (7, '27-inch 4K Monitor', 'IPS panel, 144Hz, HDR600', 449.99, 15, 'monitor.png')");
    ExecSQL("INSERT OR IGNORE INTO shop_items VALUES (8, 'Webcam 1080p', 'Full HD webcam with built-in mic', 79.99, 40, 'webcam.png')");

    // VULN: API keys saved to Windows Registry in plaintext
    SaveApiKeyToRegistry("sk_test_4eC39HqLyjWDarjtT1zdp7dc");

    // VULN: Proxy config seeded in registry
    SaveToRegistry("proxy_config", "127.0.0.1:8080:0");
    SaveToRegistry("network_settings", "127.0.0.1:8080:0");

    return TRUE;
}

sqlite3* GetDB() { return db; }

int ExecSQL(const char* sql) {
    char* err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        sqlite3_free(err);
    }
    return rc;
}

char** QuerySQL(const char* sql, int* rows, int* cols) {
    char* err = NULL;
    char** results = NULL;
    sqlite3_get_table(db, sql, &results, rows, cols, &err);
    if (err) sqlite3_free(err);
    return results;
}

BOOL LoginUser(const char* username, const char* password) {
    char sql[1024];
    snprintf(sql, sizeof(sql), "SELECT * FROM users WHERE username='%s' AND password='%s'", username, password);
    int rows, cols;
    char** res = QuerySQL(sql, &rows, &cols);
    int found = (rows > 0);
    if (res) sqlite3_free_table(res);
    return found;
}