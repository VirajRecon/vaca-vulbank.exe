#ifndef CHITFUND_H
#define CHITFUND_H
#include <windows.h>

typedef struct {
    int id;
    char name[128];
    double amount;
    char date[32];
    char description[256];
    int userId;
} ChitFund;

BOOL AddChitFund(const char* name, double amount, const char* description, int userId);
BOOL DeleteChitFund(int id);
ChitFund* GetChitFunds(int userId, int* count);
double GetTotalChitFunds(int userId);
BOOL ExportChitFundsCSV(int userId);

#endif