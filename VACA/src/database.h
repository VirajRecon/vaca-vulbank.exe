#ifndef DATABASE_H
#define DATABASE_H
#include <windows.h>
#include "sqlite3.h"

BOOL InitDatabase();
sqlite3* GetDB();
int ExecSQL(const char* sql);
char** QuerySQL(const char* sql, int* rows, int* cols);
BOOL LoginUser(const char* username, const char* password);

#endif