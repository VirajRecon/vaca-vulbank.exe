#include "card_manager.h"
#include <string.h>

static CreditCard g_cards[10];
static int g_cardCount = 0;

void AddCard(const char* number, const char* cvv, const char* expiry, const char* holder, double balance) {
    if (g_cardCount >= 10) return;
    CreditCard* c = &g_cards[g_cardCount++];
    strcpy(c->cardNumber, number);
    strcpy(c->cvv, cvv);
    strcpy(c->expiry, expiry);
    strcpy(c->holderName, holder);
    c->balance = balance;
}

void InitSampleCards() {
    AddCard("4111111111111111", "123", "12/26", "Admin User", 99999.99);
    AddCard("5500000000000004", "456", "06/27", "Test User", 5000.00);
    AddCard("340000000000009", "789", "09/28", "Manager User", 25000.00);
}