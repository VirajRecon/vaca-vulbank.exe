#ifndef AUTH_H
#define AUTH_H
#include <windows.h>

BOOL SeedDefaultUsers();
BOOL UpdatePassword(const char* username, const char* newPass);
char* GetConfigValue(const char* key);
BOOL SetConfigValue(const char* key, const char* value);

// VULN: Weak MD5 hash — passwords stored with broken cryptography
char* MD5Hash(const char* input);

// VULN: Credentials saved in plaintext to %APPDATA%\VulnBank\credentials.json
BOOL SaveCredentialsToFile(const char* username, const char* password);
char* LoadCredentialsFromFile(const char* username);

// VULN: No password policy enforcement — any password accepted
BOOL ValidatePasswordPolicy(const char* password);

// VULN: Account lockout — none exists
// (intentionally missing: no lockout mechanism, no failed attempt tracking)

#endif