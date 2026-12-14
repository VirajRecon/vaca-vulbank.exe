#include "api.h"
#include "auth.h"
#include "database.h"
#include "chitfund.h"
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

    snprintf(response, respSize, "{\"error\":\"Unknown endpoint: %s\"}", path);
}