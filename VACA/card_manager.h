#ifndef CARD_MANAGER_H
#define CARD_MANAGER_H
#include <windows.h>

typedef struct {
    char cardNumber[20];
    char cvv[5];
    char expiry[8];
    char holderName[64];
    double balance;
} CreditCard;

void AddCard(const char* number, const char* cvv, const char* expiry, const char* holder, double balance);
void InitSampleCards();

#endif