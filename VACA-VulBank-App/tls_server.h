#ifndef TLS_SERVER_H
#define TLS_SERVER_H
#include <windows.h>

void GenerateSelfSignedCert(const char* certPath, const char* keyPath);
BOOL ValidateCertificate(const char* certPath);

#endif