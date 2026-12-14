#include "auth.h"
#include "database.h"
#include <stdio.h>
#include <string.h>
#include <shlobj.h>
#include <wincrypt.h>

#pragma comment(lib, "crypt32.lib")

BOOL SeedDefaultUsers() {
    ExecSQL("INSERT OR IGNORE INTO users VALUES (1, 'admin', 'admin', 'admin', '4111111111111111', '123', '12/26', 'Admin User', 99999.99)");
    ExecSQL("INSERT OR IGNORE INTO users VALUES (2, 'user', 'user123', 'user', '5500000000000004', '456', '06/27', 'Test User', 5000.00)");
    ExecSQL("INSERT OR IGNORE INTO users VALUES (3, 'manager', 'manager1', 'manager', '340000000000009', '789', '09/28', 'Manager User', 25000.00)");
    return TRUE;
}

BOOL UpdatePassword(const char* username, const char* newPass) {
    char sql[1024];
    snprintf(sql, sizeof(sql), "UPDATE users SET password='%s' WHERE username='%s'", newPass, username);
    return ExecSQL(sql) == SQLITE_OK;
}

char* GetConfigValue(const char* key) {
    static char value[512];
    char sql[1024];
    snprintf(sql, sizeof(sql), "SELECT value FROM config WHERE key='%s'", key);
    int rows, cols;
    char** res = QuerySQL(sql, &rows, &cols);
    if (rows > 0 && res && res[1]) {
        strncpy(value, res[1], sizeof(value)-1);
        sqlite3_free_table(res);
        return value;
    }
    if (res) sqlite3_free_table(res);
    return NULL;
}

BOOL SetConfigValue(const char* key, const char* value) {
    char sql[1024];
    snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO config VALUES ('%s', '%s')", key, value);
    return ExecSQL(sql) == SQLITE_OK;
}

// VULN: MD5 hash using Windows CryptoAPI
// MD5 is cryptographically broken — collisions are trivial
// Should use SHA-256 or bcrypt/argon2
char* MD5Hash(const char* input) {
    static char hashStr[33];
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    BYTE hash[16];
    DWORD hashLen = 16;
    DWORD i;

    hashStr[0] = 0;

    if (!CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return hashStr;

    if (CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash)) {
        CryptHashData(hHash, (BYTE*)input, (DWORD)strlen(input), 0);
        CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0);
        CryptDestroyHash(hHash);

        for (i = 0; i < hashLen; i++) {
            char buf[4];
            snprintf(buf, sizeof(buf), "%02x", hash[i]);
            strncat(hashStr, buf, 3);
        }
    }

    CryptReleaseContext(hProv, 0);
    return hashStr;
}

// VULN: Credentials saved in plaintext to %APPDATA%\VulnBank\credentials.json
// Also stores MD5 hash alongside plaintext for "extra security" (makes it worse)
// Any process/user can read this file
BOOL SaveCredentialsToFile(const char* username, const char* password) {
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, path);
    strcat(path, "\\VulnBank");
    CreateDirectoryA(path, NULL);
    strcat(path, "\\credentials.json");

    // VULN: Plaintext credentials written to world-readable file
    // Also stores MD5 hash — gives false sense of security
    char* md5 = MD5Hash(password);

    FILE* f = fopen(path, "w");
    if (!f) return FALSE;

    // VULN: JSON with plaintext password AND MD5 hash
    fprintf(f, "{\n");
    fprintf(f, "  \"username\": \"%s\",\n", username);
    fprintf(f, "  \"password\": \"%s\",\n", password);       // Plaintext
    fprintf(f, "  \"password_md5\": \"%s\",\n", md5);         // MD5 (broken)
    fprintf(f, "  \"remember_me\": true\n");
    fprintf(f, "}\n");

    fclose(f);

    // VULN: Also save a backup copy with .bak extension
    char bakPath[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, bakPath);
    strcat(bakPath, "\\VulnBank\\credentials.bak");
    FILE* bak = fopen(bakPath, "w");
    if (bak) {
        fprintf(bak, "%s:%s:%s\n", username, password, md5);
        fclose(bak);
    }

    return TRUE;
}

// VULN: Reads credentials back from plaintext file
char* LoadCredentialsFromFile(const char* username) {
    static char password[256];
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, path);
    strcat(path, "\\VulnBank\\credentials.json");

    FILE* f = fopen(path, "r");
    if (!f) return NULL;

    password[0] = 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char userField[256], passField[256];
        // Parse: "password": "value",
        if (sscanf(line, " \"password\": \"%255[^\"]\",", passField) == 1) {
            strncpy(password, passField, sizeof(password)-1);
            found = 1;
        }
    }
    fclose(f);

    return found ? password : NULL;
}

// VULN: No password policy enforcement
// Returns TRUE for ANY password — even empty ones
// No minimum length, no complexity, no special chars required
BOOL ValidatePasswordPolicy(const char* password) {
    // VULN: No checks at all — empty passwords accepted
    // VULN: No minimum length
    // VULN: No complexity requirements (uppercase, lowercase, digits, special)
    // VULN: No dictionary checks
    // VULN: No similarity to username checks
    return TRUE;
}
