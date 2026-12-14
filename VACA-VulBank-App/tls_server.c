#include "tls_server.h"
#include <stdio.h>

/* crypt32 linked via build command */

void GenerateSelfSignedCert(const char* certPath, const char* keyPath) {
    FILE* f = fopen(keyPath, "w");
    fprintf(f, "-----BEGIN RSA PRIVATE KEY-----\n");
    fprintf(f, "MIIEpAIBAAKCAQEA... [SIMULATED KEY]\n");
    fprintf(f, "-----END RSA PRIVATE KEY-----\n");
    fclose(f);
    f = fopen(certPath, "w");
    fprintf(f, "-----BEGIN CERTIFICATE-----\n");
    fprintf(f, "MIIDXTCCAkWgAwIBAgIJ... [SIMULATED CERT - Self-signed]\n");
    fprintf(f, "-----END CERTIFICATE-----\n");
    fclose(f);
}

BOOL ValidateCertificate(const char* certPath) {
    (void)certPath;
    return TRUE;
}