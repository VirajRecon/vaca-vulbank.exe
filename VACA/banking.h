#ifndef BANKING_H
#define BANKING_H
#include <windows.h>

typedef struct {
    int id;
    int fromUserId;
    int toUserId;
    double amount;
    char description[256];
    char timestamp[32];
    char fromUsername[64];
    char toUsername[64];
} TransferRecord;

// Transfer money from current user to another user by username
// VULN: SQL injection in toUsername and amount
// VULN: Race condition between balance check and update
// VULN: No transaction isolation
BOOL TransferMoney(int fromUserId, const char* toUsername, double amount, const char* description);

// Get all transfers involving a user (sent or received)
// direction: "all", "sent", or "received"
// VULN: SQL injection in direction parameter when building query
TransferRecord* GetUserTransfers(int userId, int* count, const char* direction);

// Get user balance from users table
double GetUserBalance(int userId);

// Update user balance
// VULN: No validation on amount — can set any value
BOOL UpdateUserBalance(int userId, double newBalance);

// Look up username by user ID
BOOL GetUsernameById(int userId, char* out, int maxLen);

// Search users by username prefix
// VULN: Information disclosure — exposes all usernames
// VULN: SQL injection in query parameter
int SearchUsers(const char* query, int* outIds, char outNames[][64], int maxResults);

// Get user ID from username
int GetUserIdByUsername(const char* username);

// Export transfers to CSV
BOOL ExportTransfersCSV(int userId);

// ===== DEPOSIT =====
// Deposit money into user's account
// VULN: SQL injection in amount, no validation on source
// VULN: Can deposit negative amounts (withdrawal without auth)
BOOL DepositMoney(int userId, double amount, const char* method);

// ===== LOANS =====
typedef struct {
    int id;
    int userId;
    double amount;
    double interestRate;
    char status[16];       // "pending", "approved", "rejected", "paid"
    char purpose[256];
    char appliedDate[32];
    char approvedDate[32];
    double totalRepayable;
} LoanRecord;

// Apply for a loan
// VULN: SQL injection in amount, purpose
// VULN: Interest rate can be manipulated
BOOL ApplyForLoan(int userId, double amount, double interestRate, const char* purpose);

// Approve a loan (adds money to balance)
// VULN: No admin check — any user can approve their own loans
BOOL ApproveLoan(int loanId);

// Get all loans for a user
LoanRecord* GetUserLoans(int userId, int* count);

// Get total outstanding loan balance
double GetTotalLoanBalance(int userId);

#endif
