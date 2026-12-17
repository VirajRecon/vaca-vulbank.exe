#include "api.h"
#include "auth.h"
#include "database.h"
#include "chitfund.h"
#include "banking.h"
#include <stdio.h>
#include <string.h>

void UrlDecode(char* dst, const char* src) {
    unsigned char a, b;
    while (*src) {
        if (*src == '+') *dst++ = ' ';
        else if (*src == '%' && sscanf(src+1, "%2hhx%2hhx", &a, &b) >= 1) {
            *dst++ = a; src += 2;
        } else *dst++ = *src;
        src++;
    }
    *dst = 0;
}

char* GetParam(const char* request, const char* param) {
    static char value[512];
    char search[64];
    snprintf(search, sizeof(search), "%s=", param);
    const char* start = strstr(request, search);
    if (!start) return NULL;
    start += strlen(search);
    const char* end = strchr(start, '&');
    if (!end) end = strchr(start, ' ');
    if (!end) end = strchr(start, '\r');
    if (!end) end = start + strlen(start);
    int len = min((int)(end - start), 511);
    strncpy(value, start, len);
    value[len] = 0;
    UrlDecode(value, value);
    return value;
}

void HandleApiRequest(const char* method, const char* path,
    const char* request, char* response, int respSize)
{
    if (strcmp(path, "/api/login") == 0) {
        // GetParam uses a static buffer — copy immediately before next call
        char userBuf[64] = "", passBuf[64] = "";
        { char* u = GetParam(request, "username"); if (u) strncpy(userBuf, u, sizeof(userBuf)-1); else { userBuf[0] = 0; } }
        { char* p = GetParam(request, "password"); if (p) strncpy(passBuf, p, sizeof(passBuf)-1); else { passBuf[0] = 0; } }
        if (!userBuf[0] || !passBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing credentials\"}");
            return;
        }
        if (LoginUser(userBuf, passBuf)) {
            char* role = NULL;
            char sql[1024];
            snprintf(sql, sizeof(sql), "SELECT role FROM users WHERE username='%s'", userBuf);
            int rows, cols;
            char** res = QuerySQL(sql, &rows, &cols);
            if (rows > 0 && res) role = res[1];
            snprintf(response, respSize, "{\"status\":\"ok\",\"token\":\"vuln_token_%s\",\"role\":\"%s\"}", userBuf, role ? role : "user");
            if (res) sqlite3_free_table(res);
        } else {
            snprintf(response, respSize, "{\"error\":\"Invalid credentials\"}");
        }
        return;
    }

    if (strcmp(path, "/api/users") == 0) {
        int rows, cols;
        char** data = QuerySQL("SELECT id, username, role, credit_card, cvv, expiry, card_holder, balance FROM users", &rows, &cols);
        if (data) {
            char* ptr = response;
            int remaining = respSize;
            ptr += snprintf(ptr, remaining, "[");
            for (int i = 1; i <= rows; i++) {
                if (i > 1) ptr += snprintf(ptr, remaining - (ptr-response), ",");
                ptr += snprintf(ptr, remaining - (ptr-response),
                    "{\"id\":%s,\"username\":\"%s\",\"role\":\"%s\",\"card\":\"%s\",\"cvv\":\"%s\",\"expiry\":\"%s\",\"holder\":\"%s\",\"balance\":%s}",
                    data[i*cols+0], data[i*cols+1], data[i*cols+2],
                    data[i*cols+3], data[i*cols+4], data[i*cols+5],
                    data[i*cols+6], data[i*cols+7]);
            }
            ptr += snprintf(ptr, remaining - (ptr-response), "]");
            sqlite3_free_table(data);
        }
        return;
    }

    if (strstr(path, "/api/search")) {
        char* term = GetParam(request, "q");
        if (!term) {
            snprintf(response, respSize, "{\"error\":\"Missing search term\"}");
            return;
        }
        char sql[1024];
        snprintf(sql, sizeof(sql), "SELECT id, username, card_holder, credit_card FROM users WHERE credit_card LIKE '%s' OR card_holder LIKE '%s' OR username LIKE '%s'", term, term, term);
        int rows, cols;
        char** data = QuerySQL(sql, &rows, &cols);
        if (data) {
            char* ptr = response;
            int remaining = respSize;
            ptr += snprintf(ptr, remaining, "[");
            for (int i = 1; i <= rows; i++) {
                if (i > 1) ptr += snprintf(ptr, remaining - (ptr-response), ",");
                ptr += snprintf(ptr, remaining - (ptr-response),
                    "{\"id\":%s,\"username\":\"%s\",\"holder\":\"%s\",\"card\":\"%s\"}",
                    data[i*cols+0], data[i*cols+1], data[i*cols+2], data[i*cols+3]);
            }
            ptr += snprintf(ptr, remaining - (ptr-response), "]");
            sqlite3_free_table(data);
        }
        return;
    }

    if (strcmp(path, "/api/reset_password") == 0) {
        char userBuf[64] = "", passBuf[64] = "";
        { char* u = GetParam(request, "username"); if (u) strncpy(userBuf, u, sizeof(userBuf)-1); else { userBuf[0] = 0; } }
        { char* p = GetParam(request, "new_password"); if (p) strncpy(passBuf, p, sizeof(passBuf)-1); else { passBuf[0] = 0; } }
        if (!userBuf[0] || !passBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing params\"}");
            return;
        }
        if (UpdatePassword(userBuf, passBuf)) {
            snprintf(response, respSize, "{\"status\":\"Password changed for %s\"}", userBuf);
        } else {
            snprintf(response, respSize, "{\"error\":\"Failed\"}");
        }
        return;
    }

    if (strcmp(path, "/api/lock/status") == 0) {
        char* val = GetConfigValue("master_lock");
        snprintf(response, respSize, "{\"locked\":%s}", val && strcmp(val, "true") == 0 ? "true" : "false");
        return;
    }
    if (strcmp(path, "/api/lock/unlock") == 0) {
        SetConfigValue("master_lock", "false");
        snprintf(response, respSize, "{\"status\":\"unlocked\"}");
        return;
    }
    if (strcmp(path, "/api/lock/lock") == 0) {
        SetConfigValue("master_lock", "true");
        snprintf(response, respSize, "{\"status\":\"locked\"}");
        return;
    }

    if (strcmp(path, "/api/config") == 0) {
        char* apiKey = GetConfigValue("api_key");
        char* dockerCfg = GetConfigValue("docker_config");
        snprintf(response, respSize, "{\"api_key\":\"%s\",\"docker\":%s}", apiKey ? apiKey : "", dockerCfg ? dockerCfg : "{}");
        return;
    }

    if (strcmp(path, "/api/export/csv") == 0) {
        int rows, cols;
        char** data = QuerySQL("SELECT id, username, card_holder, credit_card, cvv, expiry FROM users", &rows, &cols);
        if (data) {
            char* ptr = response;
            int remaining = respSize;
            ptr += snprintf(ptr, remaining, "ID,Username,Holder,Card,CVV,Expiry\r\n");
            for (int i = 1; i <= rows; i++) {
                ptr += snprintf(ptr, remaining - (ptr-response), "%s,%s,%s,%s,%s,%s\r\n",
                    data[i*cols+0], data[i*cols+1], data[i*cols+2],
                    data[i*cols+3], data[i*cols+4], data[i*cols+5]);
            }
            sqlite3_free_table(data);
        }
        return;
    }

    if (strcmp(path, "/api/admin") == 0) {
        snprintf(response, respSize, "{\"status\":\"admin_panel\",\"message\":\"No authentication required\"}");
        return;
    }

    if (strcmp(path, "/api/admin/refund") == 0) {
        char uidBuf[32] = "", amtBuf[32] = "";
        { char* uid = GetParam(request, "user_id"); if (uid) strncpy(uidBuf, uid, sizeof(uidBuf)-1); else { uidBuf[0] = 0; } }
        { char* amt = GetParam(request, "amount"); if (amt) strncpy(amtBuf, amt, sizeof(amtBuf)-1); else { amtBuf[0] = 0; } }
        if (uidBuf[0] && amtBuf[0]) {
            char sql[1024];
            snprintf(sql, sizeof(sql), "UPDATE users SET balance = balance + %s WHERE id = %s", amtBuf, uidBuf);
            ExecSQL(sql);
            snprintf(response, respSize, "{\"status\":\"Refund processed\",\"user\":%s,\"amount\":%s}", uidBuf, amtBuf);
        } else {
            snprintf(response, respSize, "{\"error\":\"Missing params\"}");
        }
        return;
    }

    if (strcmp(path, "/api/register") == 0) {
        char userBuf[64] = "", passBuf[64] = "", cardBuf[64] = "4111111111111111";
        char cvvBuf[16] = "123", expiryBuf[16] = "12/26";
        { char* u = GetParam(request, "username"); if (u) strncpy(userBuf, u, sizeof(userBuf)-1); else { userBuf[0] = 0; } }
        { char* p = GetParam(request, "password"); if (p) strncpy(passBuf, p, sizeof(passBuf)-1); else { passBuf[0] = 0; } }
        { char* c = GetParam(request, "card"); if (c) strncpy(cardBuf, c, sizeof(cardBuf)-1); }
        { char* cv = GetParam(request, "cvv"); if (cv) strncpy(cvvBuf, cv, sizeof(cvvBuf)-1); }
        { char* e = GetParam(request, "expiry"); if (e) strncpy(expiryBuf, e, sizeof(expiryBuf)-1); }
        if (!userBuf[0] || !passBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing credentials\"}");
            return;
        }
        if (strlen(userBuf) < 3 || strlen(passBuf) < 3) {
            snprintf(response, respSize, "{\"error\":\"Username and password must be at least 3 characters\"}");
            return;
        }
        char sql[2048];
        snprintf(sql, sizeof(sql),
            "INSERT INTO users (username, password, role, credit_card, cvv, expiry, card_holder, balance) "
            "VALUES ('%s', '%s', 'user', '%s', '%s', '%s', '%s', 1000.00)",
            userBuf, passBuf, cardBuf, cvvBuf, expiryBuf, userBuf);
        if (ExecSQL(sql) == SQLITE_OK) {
            snprintf(response, respSize, "{\"status\":\"ok\",\"message\":\"Account created\"}");
        } else {
            snprintf(response, respSize, "{\"error\":\"Registration failed\"}");
        }
        return;
    }

    if (strcmp(path, "/api/chitfunds") == 0 && strcmp(method, "GET") == 0) {
        char* userId = GetParam(request, "user_id");
        if (!userId) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id\"}");
            return;
        }
        int uid = atoi(userId);
        int count;
        ChitFund* funds = GetChitFunds(uid, &count);
        char* ptr = response;
        int remaining = respSize;
        ptr += snprintf(ptr, remaining, "[");
        for (int i = 0; i < count; i++) {
            if (i > 0) ptr += snprintf(ptr, remaining - (ptr-response), ",");
            ptr += snprintf(ptr, remaining - (ptr-response),
                "{\"id\":%d,\"name\":\"%s\",\"amount\":%.2f,\"date\":\"%s\",\"desc\":\"%s\"}",
                funds[i].id, funds[i].name, funds[i].amount, funds[i].date, funds[i].description);
        }
        ptr += snprintf(ptr, remaining - (ptr-response), "]");
        free(funds);
        return;
    }

    if (strcmp(path, "/api/chitfunds/total") == 0) {
        char* userId = GetParam(request, "user_id");
        if (!userId) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id\"}");
            return;
        }
        double total = GetTotalChitFunds(atoi(userId));
        snprintf(response, respSize, "{\"total\":%.2f}", total);
        return;
    }

    if (strcmp(path, "/api/chitfunds/add") == 0) {
        char nameBuf[128] = "", amtBuf[32] = "", descBuf[256] = "", uidBuf[32] = "";
        { char* n = GetParam(request, "name"); if (n) strncpy(nameBuf, n, sizeof(nameBuf)-1); else { nameBuf[0] = 0; } }
        { char* a = GetParam(request, "amount"); if (a) strncpy(amtBuf, a, sizeof(amtBuf)-1); else { amtBuf[0] = 0; } }
        { char* d = GetParam(request, "desc"); if (d) strncpy(descBuf, d, sizeof(descBuf)-1); else { descBuf[0] = 0; } }
        { char* u = GetParam(request, "user_id"); if (u) strncpy(uidBuf, u, sizeof(uidBuf)-1); else { uidBuf[0] = 0; } }
        if (!nameBuf[0] || !amtBuf[0] || !uidBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing params\"}");
            return;
        }
        double amt = atof(amtBuf);
        if (strlen(nameBuf) < 1 || amt <= 0) {
            snprintf(response, respSize, "{\"error\":\"Invalid name or amount\"}");
            return;
        }
        if (AddChitFund(nameBuf, amt, descBuf, atoi(uidBuf))) {
            snprintf(response, respSize, "{\"status\":\"ok\",\"message\":\"Chit fund added\"}");
        } else {
            snprintf(response, respSize, "{\"error\":\"Failed to add chit fund\"}");
        }
        return;
    }

    if (strcmp(path, "/api/shop/items") == 0) {
        int rows, cols;
        char** data = QuerySQL("SELECT id, name, description, price, stock FROM shop_items ORDER BY id", &rows, &cols);
        if (data) {
            char* ptr = response;
            int remaining = respSize;
            ptr += snprintf(ptr, remaining, "[");
            for (int i = 1; i <= rows; i++) {
                if (i > 1) ptr += snprintf(ptr, remaining - (ptr-response), ",");
                ptr += snprintf(ptr, remaining - (ptr-response),
                    "{\"id\":%s,\"name\":\"%s\",\"description\":\"%s\",\"price\":%s,\"stock\":%s}",
                    data[i*cols+0], data[i*cols+1], data[i*cols+2],
                    data[i*cols+3], data[i*cols+4]);
            }
            ptr += snprintf(ptr, remaining - (ptr-response), "]");
            sqlite3_free_table(data);
        }
        return;
    }

    if (strcmp(path, "/api/shop/purchase") == 0) {
        char itemIdBuf[32] = "", qtyBuf[32] = "", userIdBuf[32] = "";
        { char* iid = GetParam(request, "item_id"); if (iid) strncpy(itemIdBuf, iid, sizeof(itemIdBuf)-1); else { itemIdBuf[0] = 0; } }
        { char* qty = GetParam(request, "quantity"); if (qty) strncpy(qtyBuf, qty, sizeof(qtyBuf)-1); else { qtyBuf[0] = 0; } }
        { char* uid = GetParam(request, "user_id"); if (uid) strncpy(userIdBuf, uid, sizeof(userIdBuf)-1); else { userIdBuf[0] = 0; } }
        if (!itemIdBuf[0] || !qtyBuf[0] || !userIdBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing params\"}");
            return;
        }
        // VULN: SQL injection in item_id and quantity
        // First calculate price (vulnerable to injection)
        char priceSql[1024];
        snprintf(priceSql, sizeof(priceSql),
            "SELECT price * %s FROM shop_items WHERE id=%s", qtyBuf, itemIdBuf);
        int pRows, pCols;
        char** pData = QuerySQL(priceSql, &pRows, &pCols);
        double totalPrice = 0;
        if (pData && pRows > 0 && pData[1]) {
            totalPrice = atof(pData[1]);
        }
        if (pData) sqlite3_free_table(pData);

        char sql[2048];
        snprintf(sql, sizeof(sql),
            "INSERT INTO purchases (user_id, item_id, quantity, total_price) "
            "VALUES (%s, %s, %s, %f)",
            userIdBuf, itemIdBuf, qtyBuf, totalPrice);
        if (ExecSQL(sql) == SQLITE_OK) {
            // VULN: Second injection to decrement stock
            char stockSql[1024];
            snprintf(stockSql, sizeof(stockSql),
                "UPDATE shop_items SET stock = stock - %s WHERE id = %s", qtyBuf, itemIdBuf);
            ExecSQL(stockSql);
            snprintf(response, respSize, "{\"status\":\"ok\",\"message\":\"Purchase successful\"}");
        } else {
            snprintf(response, respSize, "{\"error\":\"Purchase failed\"}");
        }
        return;
    }

    if (strcmp(path, "/api/shop/purchases") == 0) {
        char userIdBuf[32] = "";
        { char* uid = GetParam(request, "user_id"); if (uid) strncpy(userIdBuf, uid, sizeof(userIdBuf)-1); else { userIdBuf[0] = 0; } }
        if (!userIdBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id\"}");
            return;
        }
        // VULN: SQL injection in user_id
        char sql[1024];
        snprintf(sql, sizeof(sql),
            "SELECT p.id, p.item_id, s.name, p.quantity, p.total_price, p.purchase_date "
            "FROM purchases p LEFT JOIN shop_items s ON p.item_id = s.id "
            "WHERE p.user_id = %s ORDER BY p.purchase_date DESC", userIdBuf);
        int rows, cols;
        char** data = QuerySQL(sql, &rows, &cols);
        if (data) {
            char* ptr = response;
            int remaining = respSize;
            ptr += snprintf(ptr, remaining, "[");
            for (int i = 1; i <= rows; i++) {
                if (i > 1) ptr += snprintf(ptr, remaining - (ptr-response), ",");
                ptr += snprintf(ptr, remaining - (ptr-response),
                    "{\"id\":%s,\"item_id\":%s,\"item_name\":\"%s\",\"qty\":%s,\"total\":%s,\"date\":\"%s\"}",
                    data[i*cols+0], data[i*cols+1], data[i*cols+2] ? data[i*cols+2] : "Unknown",
                    data[i*cols+3], data[i*cols+4], data[i*cols+5] ? data[i*cols+5] : "");
            }
            ptr += snprintf(ptr, remaining - (ptr-response), "]");
            sqlite3_free_table(data);
        }
        return;
    }

    if (strcmp(path, "/api/chitfunds/delete") == 0) {
        char* id = GetParam(request, "id");
        if (!id) {
            snprintf(response, respSize, "{\"error\":\"Missing id\"}");
            return;
        }
        DeleteChitFund(atoi(id));
        snprintf(response, respSize, "{\"status\":\"ok\",\"message\":\"Deleted\"}");
        return;
    }

    // ===== BANKING API ENDPOINTS =====

    // GET /api/balance?user_id=X
    if (strcmp(path, "/api/balance") == 0) {
        char* userId = GetParam(request, "user_id");
        if (!userId) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id\"}");
            return;
        }
        double balance = GetUserBalance(atoi(userId));
        char username[64] = "";
        GetUsernameById(atoi(userId), username, sizeof(username));
        snprintf(response, respSize, "{\"user_id\":%s,\"username\":\"%s\",\"balance\":%.2f}", userId, username, balance);
        return;
    }

    // POST /api/transfer?from=X&to=Y&amount=Z&desc=...
    // VULN: No authentication — anyone can call
    // VULN: SQL injection in all parameters
    if (strcmp(path, "/api/transfer") == 0) {
        char fromBuf[32] = "", toBuf[64] = "", amtBuf[32] = "", descBuf[256] = "";
        { char* f = GetParam(request, "from"); if (f) strncpy(fromBuf, f, sizeof(fromBuf)-1); else { fromBuf[0] = 0; } }
        { char* t = GetParam(request, "to"); if (t) strncpy(toBuf, t, sizeof(toBuf)-1); else { toBuf[0] = 0; } }
        { char* a = GetParam(request, "amount"); if (a) strncpy(amtBuf, a, sizeof(amtBuf)-1); else { amtBuf[0] = 0; } }
        { char* d = GetParam(request, "desc"); if (d) strncpy(descBuf, d, sizeof(descBuf)-1); else { descBuf[0] = 0; } }

        if (!fromBuf[0] || !toBuf[0] || !amtBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing params: from, to, amount required\"}");
            return;
        }

        int fromId = atoi(fromBuf);
        double amount = atof(amtBuf);

        // VULN: SQL injection in toBuf — recipient username is unsanitized
        // VULN: IDOR — from_user_id is user-supplied, can impersonate any user
        if (TransferMoney(fromId, toBuf, amount, descBuf[0] ? descBuf : "API transfer")) {
            double newBalance = GetUserBalance(fromId);
            int toId = GetUserIdByUsername(toBuf);
            snprintf(response, respSize,
                "{\"status\":\"ok\",\"message\":\"Transfer completed\","
                "\"from_user_id\":%d,\"to\":\"%s\",\"to_user_id\":%d,\"amount\":%.2f,\"new_balance\":%.2f}",
                fromId, toBuf, toId, amount, newBalance);
        } else {
            snprintf(response, respSize, "{\"error\":\"Transfer failed\"}");
        }
        return;
    }

    // GET /api/transactions?user_id=X&filter=all|sent|received
    if (strcmp(path, "/api/transactions") == 0) {
        char userIdBuf[32] = "", filterBuf[16] = "all";
        { char* u = GetParam(request, "user_id"); if (u) strncpy(userIdBuf, u, sizeof(userIdBuf)-1); else { userIdBuf[0] = 0; } }
        { char* f = GetParam(request, "filter"); if (f) strncpy(filterBuf, f, sizeof(filterBuf)-1); }

        if (!userIdBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id\"}");
            return;
        }

        int uid = atoi(userIdBuf);
        int count;
        TransferRecord* transfers = GetUserTransfers(uid, &count, filterBuf);

        char* ptr = response;
        int remaining = respSize;
        ptr += snprintf(ptr, remaining, "{\"transactions\":[");
        if (transfers) {
            for (int i = 0; i < count; i++) {
                if (i > 0) ptr += snprintf(ptr, remaining - (ptr - response), ",");
                ptr += snprintf(ptr, remaining - (ptr - response),
                    "{\"id\":%d,\"from_user_id\":%d,\"to_user_id\":%d,"
                    "\"from_username\":\"%s\",\"to_username\":\"%s\","
                    "\"amount\":%.2f,\"description\":\"%s\",\"timestamp\":\"%s\"}",
                    transfers[i].id, transfers[i].fromUserId, transfers[i].toUserId,
                    transfers[i].fromUsername, transfers[i].toUsername,
                    transfers[i].amount, transfers[i].description, transfers[i].timestamp);
            }
            free(transfers);
        }
        ptr += snprintf(ptr, remaining - (ptr - response), "],");
        // Include current balance
        double balance = GetUserBalance(uid);
        ptr += snprintf(ptr, remaining - (ptr - response), "\"balance\":%.2f}", balance);
        return;
    }

    // GET /api/users/search?q=query
    // VULN: Information disclosure — enumerates users
    // VULN: SQL injection in query parameter
    if (strcmp(path, "/api/users/search") == 0) {
        char* query = GetParam(request, "q");
        if (!query) {
            snprintf(response, respSize, "{\"error\":\"Missing search query\"}");
            return;
        }

        int ids[100];
        char names[100][64];
        int count = SearchUsers(query, ids, names, 100);

        char* ptr = response;
        int remaining = respSize;
        ptr += snprintf(ptr, remaining, "{\"results\":[");
        for (int i = 0; i < count; i++) {
            if (i > 0) ptr += snprintf(ptr, remaining - (ptr - response), ",");
            ptr += snprintf(ptr, remaining - (ptr - response),
                "{\"id\":%d,\"username\":\"%s\"}", ids[i], names[i]);
        }
        ptr += snprintf(ptr, remaining - (ptr - response), "],\"count\":%d}", count);
        return;
    }

    // ===== DEPOSIT API =====

    // POST /api/deposit?user_id=X&amount=Y&method=Z
    // VULN: No authentication — anyone can deposit to any user
    // VULN: Negative amounts withdraw money
    // VULN: SQL injection in amount and method
    if (strcmp(path, "/api/deposit") == 0) {
        char userIdBuf[32] = "", amtBuf[32] = "", methodBuf[128] = "cash";
        { char* u = GetParam(request, "user_id"); if (u) strncpy(userIdBuf, u, sizeof(userIdBuf)-1); else { userIdBuf[0] = 0; } }
        { char* a = GetParam(request, "amount"); if (a) strncpy(amtBuf, a, sizeof(amtBuf)-1); else { amtBuf[0] = 0; } }
        { char* m = GetParam(request, "method"); if (m) strncpy(methodBuf, m, sizeof(methodBuf)-1); }

        if (!userIdBuf[0] || !amtBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id or amount\"}");
            return;
        }

        int uid = atoi(userIdBuf);
        double amount = atof(amtBuf);

        if (DepositMoney(uid, amount, methodBuf)) {
            double newBalance = GetUserBalance(uid);
            snprintf(response, respSize,
                "{\"status\":\"ok\",\"message\":\"Deposit processed\","
                "\"user_id\":%d,\"amount\":%.2f,\"new_balance\":%.2f}",
                uid, amount, newBalance);
        } else {
            snprintf(response, respSize, "{\"error\":\"Deposit failed\"}");
        }
        return;
    }

    // ===== LOAN API =====

    // POST /api/loans/apply?user_id=X&amount=Y&interest=Z&purpose=...
    // VULN: User sets own interest rate
    // VULN: SQL injection in all parameters
    if (strcmp(path, "/api/loans/apply") == 0) {
        char userIdBuf[32] = "", amtBuf[32] = "", interestBuf[32] = "5.0", purposeBuf[256] = "";
        { char* u = GetParam(request, "user_id"); if (u) strncpy(userIdBuf, u, sizeof(userIdBuf)-1); else { userIdBuf[0] = 0; } }
        { char* a = GetParam(request, "amount"); if (a) strncpy(amtBuf, a, sizeof(amtBuf)-1); else { amtBuf[0] = 0; } }
        { char* i = GetParam(request, "interest"); if (i) strncpy(interestBuf, i, sizeof(interestBuf)-1); }
        { char* p = GetParam(request, "purpose"); if (p) strncpy(purposeBuf, p, sizeof(purposeBuf)-1); else { strcpy(purposeBuf, "Personal loan"); } }

        if (!userIdBuf[0] || !amtBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id or amount\"}");
            return;
        }

        int uid = atoi(userIdBuf);
        double amount = atof(amtBuf);
        double interest = atof(interestBuf);

        if (ApplyForLoan(uid, amount, interest, purposeBuf)) {
            snprintf(response, respSize,
                "{\"status\":\"ok\",\"message\":\"Loan application submitted\","
                "\"user_id\":%d,\"amount\":%.2f,\"interest_rate\":%.1f}",
                uid, amount, interest);
        } else {
            snprintf(response, respSize, "{\"error\":\"Loan application failed\"}");
        }
        return;
    }

    // GET /api/loans?user_id=X
    if (strcmp(path, "/api/loans") == 0) {
        char userIdBuf[32] = "";
        { char* u = GetParam(request, "user_id"); if (u) strncpy(userIdBuf, u, sizeof(userIdBuf)-1); else { userIdBuf[0] = 0; } }

        if (!userIdBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing user_id\"}");
            return;
        }

        int uid = atoi(userIdBuf);
        int count;
        LoanRecord* loans = GetUserLoans(uid, &count);

        char* ptr = response;
        int remaining = respSize;
        ptr += snprintf(ptr, remaining, "{\"loans\":[");
        if (loans) {
            for (int i = 0; i < count; i++) {
                if (i > 0) ptr += snprintf(ptr, remaining - (ptr - response), ",");
                ptr += snprintf(ptr, remaining - (ptr - response),
                    "{\"id\":%d,\"amount\":%.2f,\"interest_rate\":%.1f,"
                    "\"status\":\"%s\",\"purpose\":\"%s\",\"applied\":\"%s\","
                    "\"approved\":\"%s\",\"total_repayable\":%.2f}",
                    loans[i].id, loans[i].amount, loans[i].interestRate,
                    loans[i].status, loans[i].purpose,
                    loans[i].appliedDate, loans[i].approvedDate,
                    loans[i].totalRepayable);
            }
            free(loans);
        }
        double totalLoan = GetTotalLoanBalance(uid);
        ptr += snprintf(ptr, remaining - (ptr - response),
            "],\"total_outstanding\":%.2f}", totalLoan);
        return;
    }

    // POST /api/loans/approve?loan_id=X
    // VULN: No admin check — anyone can approve any loan
    if (strcmp(path, "/api/loans/approve") == 0) {
        char loanIdBuf[32] = "";
        { char* l = GetParam(request, "loan_id"); if (l) strncpy(loanIdBuf, l, sizeof(loanIdBuf)-1); else { loanIdBuf[0] = 0; } }

        if (!loanIdBuf[0]) {
            snprintf(response, respSize, "{\"error\":\"Missing loan_id\"}");
            return;
        }

        int loanId = atoi(loanIdBuf);
        if (ApproveLoan(loanId)) {
            snprintf(response, respSize,
                "{\"status\":\"ok\",\"message\":\"Loan approved and disbursed\",\"loan_id\":%d}", loanId);
        } else {
            snprintf(response, respSize, "{\"error\":\"Failed to approve loan\"}");
        }
        return;
    }

    snprintf(response, respSize, "{\"error\":\"Unknown endpoint: %s\"}", path);
}