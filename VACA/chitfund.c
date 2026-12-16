#include "chitfund.h"
#include "database.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <shlobj.h>

BOOL AddChitFund(const char* name, double amount, const char* description, int userId) {
    char sql[2048];
    // VULN: SQL injection in name, description fields
    snprintf(sql, sizeof(sql),
        "INSERT INTO chitfunds (name, amount, description, user_id, date) VALUES ('%s', %f, '%s', %d, datetime('now'))",
        name, amount, description, userId);
    return ExecSQL(sql) == SQLITE_OK;
}

BOOL DeleteChitFund(int id) {
    char sql[256];
    snprintf(sql, sizeof(sql), "DELETE FROM chitfunds WHERE id=%d", id);
    return ExecSQL(sql) == SQLITE_OK;
}

ChitFund* GetChitFunds(int userId, int* count) {
    *count = 0;
    char sql[512];
    snprintf(sql, sizeof(sql), "SELECT id, name, amount, date, description, user_id FROM chitfunds WHERE user_id=%d ORDER BY date DESC", userId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (!data || rows == 0) return NULL;

    ChitFund* funds = (ChitFund*)malloc(sizeof(ChitFund) * rows);
    for (int i = 0; i < rows; i++) {
        funds[i].id = atoi(data[(i+1)*cols + 0]);
        strncpy(funds[i].name, data[(i+1)*cols + 1], sizeof(funds[i].name)-1);
        funds[i].amount = atof(data[(i+1)*cols + 2]);
        strncpy(funds[i].date, data[(i+1)*cols + 3], sizeof(funds[i].date)-1);
        strncpy(funds[i].description, data[(i+1)*cols + 4], sizeof(funds[i].description)-1);
        funds[i].userId = atoi(data[(i+1)*cols + 5]);
    }
    *count = rows;
    sqlite3_free_table(data);
    return funds;
}

double GetTotalChitFunds(int userId) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT SUM(amount) FROM chitfunds WHERE user_id=%d", userId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data && rows > 0 && data[1]) {
        double total = atof(data[1]);
        sqlite3_free_table(data);
        return total;
    }
    if (data) sqlite3_free_table(data);
    return 0.0;
}

BOOL ExportChitFundsCSV(int userId) {
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_DESKTOP, NULL, 0, path);
    strcat(path, "\\ChitFunds_Export.csv");

    FILE* f = fopen(path, "w");
    if (!f) return FALSE;

    fprintf(f, "ID,Name,Amount,Date,Description\r\n");

    char sql[512];
    snprintf(sql, sizeof(sql), "SELECT id, name, amount, date, description FROM chitfunds WHERE user_id=%d", userId);
    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data) {
        for (int i = 1; i <= rows; i++) {
            // VULN: CSV injection — name and description not sanitized
            fprintf(f, "%s,%s,%s,%s,%s\r\n",
                data[i*cols+0], data[i*cols+1], data[i*cols+2],
                data[i*cols+3], data[i*cols+4]);
        }
        sqlite3_free_table(data);
    }

    // CSV injection via user-supplied chit fund name/description fields

    fclose(f);
    return TRUE;
}