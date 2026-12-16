#include "banking.h"
#include "database.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <shlobj.h>

// VULN: Transfer money with SQL injection opportunities
// VULN: No authentication — anyone can call
// VULN: Race condition — no transaction lock between balance check and update
BOOL TransferMoney(int fromUserId, const char* toUsername, double amount, const char* description) {
    if (!toUsername || strlen(toUsername) == 0 || amount <= 0) {
        return FALSE;
    }

    // VULN: SQL injection in toUsername — directly interpolated
    char lookupSql[1024];
    snprintf(lookupSql, sizeof(lookupSql),
        "SELECT id, balance FROM users WHERE username='%s'", toUsername);

    int rows, cols;
    char** data = QuerySQL(lookupSql, &rows, &cols);
    if (!data || rows == 0) {
        if (data) sqlite3_free_table(data);
        return FALSE;
    }

    int toUserId = atoi(data[1 * cols + 0]);
    double recipientBalance = atof(data[1 * cols + 1]);
    sqlite3_free_table(data);

    if (fromUserId == toUserId) {
        return FALSE; // Cannot transfer to self
    }

    // VULN: Balance check is separate from update — race condition possible
    double senderBalance = GetUserBalance(fromUserId);
    if (senderBalance < amount) {
        // VULN: Even with insufficient balance, SQL injection in amount can bypass
        // by using a subquery like "0 OR 1=1" that makes the condition pass
        return FALSE;
    }

    // VULN: SQL injection in description field
    // VULN: No atomicity — if one update fails, money could be lost
    char deductSql[1024];
    snprintf(deductSql, sizeof(deductSql),
        "UPDATE users SET balance = balance - %f WHERE id = %d",
        amount, fromUserId);
    if (ExecSQL(deductSql) != SQLITE_OK) {
        return FALSE;
    }

    // VULN: If this fails after deduction, money is lost (no rollback)
    char creditSql[1024];
    snprintf(creditSql, sizeof(creditSql),
        "UPDATE users SET balance = balance + %f WHERE id = %d",
        amount, toUserId);
    if (ExecSQL(creditSql) != SQLITE_OK) {
        // VULN: Money deducted but not credited — funds disappear
        return FALSE;
    }

    // VULN: SQL injection in description
    char desc[512];
    if (description && strlen(description) > 0) {
        // VULN: Direct interpolation without sanitization
        snprintf(desc, sizeof(desc), "%s", description);
    } else {
        strcpy(desc, "Bank transfer");
    }

    // Record the transfer
    // VULN: SQL injection in description field
    char transferSql[2048];
    snprintf(transferSql, sizeof(transferSql),
        "INSERT INTO transfers (from_user_id, to_user_id, amount, description, timestamp) "
        "VALUES (%d, %d, %f, '%s', datetime('now'))",
        fromUserId, toUserId, amount, desc);
    ExecSQL(transferSql);

    return TRUE;
}

// Get transfers for a user
// direction: "all" — all transfers, "sent" — only sent, "received" — only received
TransferRecord* GetUserTransfers(int userId, int* count, const char* direction) {
    *count = 0;
    char sql[2048];

    if (direction && strcmp(direction, "sent") == 0) {
        snprintf(sql, sizeof(sql),
            "SELECT t.id, t.from_user_id, t.to_user_id, t.amount, "
            "t.description, t.timestamp, "
            "fu.username AS from_username, tu.username AS to_username "
            "FROM transfers t "
            "LEFT JOIN users fu ON t.from_user_id = fu.id "
            "LEFT JOIN users tu ON t.to_user_id = tu.id "
            "WHERE t.from_user_id = %d ORDER BY t.timestamp DESC", userId);
    } else if (direction && strcmp(direction, "received") == 0) {
        snprintf(sql, sizeof(sql),
            "SELECT t.id, t.from_user_id, t.to_user_id, t.amount, "
            "t.description, t.timestamp, "
            "fu.username AS from_username, tu.username AS to_username "
            "FROM transfers t "
            "LEFT JOIN users fu ON t.from_user_id = fu.id "
            "LEFT JOIN users tu ON t.to_user_id = tu.id "
            "WHERE t.to_user_id = %d ORDER BY t.timestamp DESC", userId);
    } else {
        // VULN: SQL injection if direction is a crafted string that gets through
        snprintf(sql, sizeof(sql),
            "SELECT t.id, t.from_user_id, t.to_user_id, t.amount, "
            "t.description, t.timestamp, "
            "fu.username AS from_username, tu.username AS to_username "
            "FROM transfers t "
            "LEFT JOIN users fu ON t.from_user_id = fu.id "
            "LEFT JOIN users tu ON t.to_user_id = tu.id "
            "WHERE t.from_user_id = %d OR t.to_user_id = %d "
            "ORDER BY t.timestamp DESC", userId, userId);
    }

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (!data || rows == 0) {
        if (data) sqlite3_free_table(data);
        return NULL;
    }

    TransferRecord* transfers = (TransferRecord*)malloc(sizeof(TransferRecord) * rows);
    if (!transfers) {
        sqlite3_free_table(data);
        return NULL;
    }

    for (int i = 0; i < rows; i++) {
        transfers[i].id = atoi(data[(i + 1) * cols + 0]);
        transfers[i].fromUserId = atoi(data[(i + 1) * cols + 1]);
        transfers[i].toUserId = atoi(data[(i + 1) * cols + 2]);
        transfers[i].amount = atof(data[(i + 1) * cols + 3]);
        strncpy(transfers[i].description, data[(i + 1) * cols + 4] ? data[(i + 1) * cols + 4] : "", sizeof(transfers[i].description) - 1);
        strncpy(transfers[i].timestamp, data[(i + 1) * cols + 5] ? data[(i + 1) * cols + 5] : "", sizeof(transfers[i].timestamp) - 1);
        strncpy(transfers[i].fromUsername, data[(i + 1) * cols + 6] ? data[(i + 1) * cols + 6] : "Unknown", sizeof(transfers[i].fromUsername) - 1);
        strncpy(transfers[i].toUsername, data[(i + 1) * cols + 7] ? data[(i + 1) * cols + 7] : "Unknown", sizeof(transfers[i].toUsername) - 1);
    }

    *count = rows;
    sqlite3_free_table(data);
    return transfers;
}

// Get user balance from users table
double GetUserBalance(int userId) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT balance FROM users WHERE id=%d", userId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data && rows > 0 && data[1]) {
        double bal = atof(data[1]);
        sqlite3_free_table(data);
        return bal;
    }
    if (data) sqlite3_free_table(data);
    return 0.0;
}

// VULN: No validation — can set any balance, including negative
BOOL UpdateUserBalance(int userId, double newBalance) {
    char sql[256];
    snprintf(sql, sizeof(sql), "UPDATE users SET balance=%f WHERE id=%d", newBalance, userId);
    return ExecSQL(sql) == SQLITE_OK;
}

BOOL GetUsernameById(int userId, char* out, int maxLen) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT username FROM users WHERE id=%d", userId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data && rows > 0 && data[1]) {
        strncpy(out, data[1], maxLen - 1);
        out[maxLen - 1] = 0;
        sqlite3_free_table(data);
        return TRUE;
    }
    if (data) sqlite3_free_table(data);
    return FALSE;
}

// VULN: SQL injection in query parameter
// VULN: Information disclosure — enumerates all users
int SearchUsers(const char* query, int* outIds, char outNames[][64], int maxResults) {
    if (!query || strlen(query) == 0) return 0;

    // VULN: Direct interpolation — SQL injection
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "SELECT id, username FROM users WHERE username LIKE '%%%s%%' OR card_holder LIKE '%%%s%%' LIMIT %d",
        query, query, maxResults);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (!data) return 0;

    int count = 0;
    for (int i = 1; i <= rows && count < maxResults; i++) {
        outIds[count] = atoi(data[i * cols + 0]);
        strncpy(outNames[count], data[i * cols + 1], 63);
        outNames[count][63] = 0;
        count++;
    }

    sqlite3_free_table(data);
    return count;
}

// Get user ID from username
// VULN: SQL injection in username
int GetUserIdByUsername(const char* username) {
    if (!username || strlen(username) == 0) return -1;

    // VULN: Direct interpolation
    char sql[512];
    snprintf(sql, sizeof(sql), "SELECT id FROM users WHERE username='%s'", username);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data && rows > 0 && data[1]) {
        int id = atoi(data[1]);
        sqlite3_free_table(data);
        return id;
    }
    if (data) sqlite3_free_table(data);
    return -1;
}

// Export transfers to CSV for the current user
// VULN: CSV injection via description field
BOOL ExportTransfersCSV(int userId) {
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_DESKTOP, NULL, 0, path);
    strcat(path, "\\VulnBank_Transactions.csv");

    FILE* f = fopen(path, "w");
    if (!f) return FALSE;

    fprintf(f, "ID,From,To,Amount,Description,Date\r\n");

    char sql[1024];
    snprintf(sql, sizeof(sql),
        "SELECT t.id, fu.username, tu.username, t.amount, t.description, t.timestamp "
        "FROM transfers t "
        "LEFT JOIN users fu ON t.from_user_id = fu.id "
        "LEFT JOIN users tu ON t.to_user_id = tu.id "
        "WHERE t.from_user_id = %d OR t.to_user_id = %d "
        "ORDER BY t.timestamp DESC", userId, userId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (data) {
        for (int i = 1; i <= rows; i++) {
            // VULN: CSV injection — description not sanitized
            fprintf(f, "%s,%s,%s,%s,%s,%s\r\n",
                data[i * cols + 0],
                data[i * cols + 1] ? data[i * cols + 1] : "",
                data[i * cols + 2] ? data[i * cols + 2] : "",
                data[i * cols + 3] ? data[i * cols + 3] : "",
                data[i * cols + 4] ? data[i * cols + 4] : "",
                data[i * cols + 5] ? data[i * cols + 5] : "");
        }
        sqlite3_free_table(data);
    }

    fclose(f);
    return TRUE;
}

// ===== DEPOSIT =====

// VULN: SQL injection in amount and method fields
// VULN: Negative amounts withdraw money instead of depositing
// VULN: No validation on deposit method/source
BOOL DepositMoney(int userId, double amount, const char* method) {
    if (amount == 0) return FALSE;

    // VULN: No minimum/maximum deposit limits
    // VULN: Negative amount allowed — effectively an unauthorized withdrawal
    // VULN: Amount directly interpolated
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "UPDATE users SET balance = balance + %f WHERE id = %d",
        amount, userId);

    if (ExecSQL(sql) != SQLITE_OK) {
        return FALSE;
    }

    // Record deposit transaction
    // VULN: SQL injection in method and description
    char methodSafe[128] = "deposit";
    if (method && strlen(method) > 0) {
        // VULN: Direct interpolation without sanitization
        snprintf(methodSafe, sizeof(methodSafe), "%s", method);
    }

    char transferSql[2048];
    snprintf(transferSql, sizeof(transferSql),
        "INSERT INTO transfers (from_user_id, to_user_id, amount, description, timestamp) "
        "VALUES (%d, %d, %f, 'Deposit via %s', datetime('now'))",
        userId, userId, amount, methodSafe);
    ExecSQL(transferSql);

    return TRUE;
}

// ===== LOANS =====

// VULN: SQL injection in amount, purpose, interest rate
// VULN: User can set their own interest rate (including 0%)
// VULN: No credit check — anyone can apply
BOOL ApplyForLoan(int userId, double amount, double interestRate, const char* purpose) {
    if (amount <= 0 || interestRate < 0) return FALSE;

    // VULN: SQL injection in purpose field
    char purposeSafe[512];
    if (purpose && strlen(purpose) > 0) {
        // VULN: Direct interpolation
        snprintf(purposeSafe, sizeof(purposeSafe), "%s", purpose);
    } else {
        strcpy(purposeSafe, "Personal loan");
    }

    // Calculate total repayable (simple interest)
    // VULN: User-controlled interest rate — can set 0% or even negative
    double totalRepayable = amount + (amount * interestRate / 100.0);

    // VULN: SQL injection in amount and interestRate
    char sql[2048];
    snprintf(sql, sizeof(sql),
        "INSERT INTO loans (user_id, amount, interest_rate, status, purpose, "
        "applied_date, total_repayable) "
        "VALUES (%d, %f, %f, 'pending', '%s', datetime('now'), %f)",
        userId, amount, interestRate, purposeSafe, totalRepayable);

    return ExecSQL(sql) == SQLITE_OK;
}

// VULN: No admin check — any user can approve any loan
// VULN: No authorization — just passes loan ID
BOOL ApproveLoan(int loanId) {
    // Get loan details first
    char sql[512];
    snprintf(sql, sizeof(sql), "SELECT user_id, amount, total_repayable FROM loans WHERE id=%d", loanId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (!data || rows == 0) {
        if (data) sqlite3_free_table(data);
        return FALSE;
    }

    int userId = atoi(data[1 * cols + 0]);
    double amount = atof(data[1 * cols + 1]);
    double totalRepayable = atof(data[1 * cols + 2]);
    sqlite3_free_table(data);

    // VULN: No check if already approved or rejected
    // VULN: Can approve loans multiple times

    // Add loan amount to user balance
    char updateSql[1024];
    snprintf(updateSql, sizeof(updateSql),
        "UPDATE users SET balance = balance + %f WHERE id = %d",
        amount, userId);
    if (ExecSQL(updateSql) != SQLITE_OK) {
        return FALSE;
    }

    // Mark loan as approved
    char approveSql[512];
    snprintf(approveSql, sizeof(approveSql),
        "UPDATE loans SET status='approved', approved_date=datetime('now') WHERE id=%d",
        loanId);
    ExecSQL(approveSql);

    // Record the disbursement
    char transferSql[2048];
    snprintf(transferSql, sizeof(transferSql),
        "INSERT INTO transfers (from_user_id, to_user_id, amount, description, timestamp) "
        "VALUES (%d, %d, %f, 'Loan disbursement (repayable: %.2f)', datetime('now'))",
        userId, userId, amount, totalRepayable);
    ExecSQL(transferSql);

    return TRUE;
}

// Get all loans for a user
LoanRecord* GetUserLoans(int userId, int* count) {
    *count = 0;
    char sql[1024];
    snprintf(sql, sizeof(sql),
        "SELECT id, user_id, amount, interest_rate, status, purpose, "
        "applied_date, approved_date, total_repayable "
        "FROM loans WHERE user_id=%d ORDER BY applied_date DESC", userId);

    int rows, cols;
    char** data = QuerySQL(sql, &rows, &cols);
    if (!data || rows == 0) {
        if (data) sqlite3_free_table(data);
        return NULL;
    }

    LoanRecord* loans = (LoanRecord*)malloc(sizeof(LoanRecord) * rows);
    if (!loans) {
        sqlite3_free_table(data);
        return NULL;
    }

    for (int i = 0; i < rows; i++) {
        loans[i].id = atoi(data[(i + 1) * cols + 0]);
        loans[i].userId = atoi(data[(i + 1) * cols + 1]);
        loans[i].amount = atof(data[(i + 1) * cols + 2]);
        loans[i].interestRate = atof(data[(i + 1) * cols + 3]);
        strncpy(loans[i].status, data[(i + 1) * cols + 4] ? data[(i + 1) * cols + 4] : "unknown", sizeof(loans[i].status) - 1);
        strncpy(loans[i].purpose, data[(i + 1) * cols + 5] ? data[(i + 1) * cols + 5] : "", sizeof(loans[i].purpose) - 1);
        strncpy(loans[i].appliedDate, data[(i + 1) * cols + 6] ? data[(i + 1) * cols + 6] : "", sizeof(loans[i].appliedDate) - 1);
        strncpy(loans[i].approvedDate, data[(i + 1) * cols + 7] ? data[(i + 1) * cols + 7] : "", sizeof(loans[i].approvedDate) - 1);
        loans[i].totalRepayable = atof(data[(i + 1) * cols + 8]);
    }

    *count = rows;
    sqlite3_free_table(data);
    return loans;
}

// Get total outstanding loan balance for a user
double GetTotalLoanBalance(int userId) {
    char sql[512];
    snprintf(sql, sizeof(sql),
        "SELECT COALESCE(SUM(total_repayable), 0) FROM loans "
        "WHERE user_id=%d AND status='approved'", userId);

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
