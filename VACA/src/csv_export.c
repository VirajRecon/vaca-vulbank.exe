#include <stdio.h>
#include <string.h>
#include <shlobj.h>

// VULN: CSV injection via user-supplied data
// When a user enters Excel formulas in chit fund name/description fields,
// those formulas are exported unsanitized and execute when opened in Excel.
// No hardcoded payloads — injection comes purely from user input.
void ExportCSV() {
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_DESKTOP, NULL, 0, path);
    strcat(path, "\\VulnBank_Users.csv");
    FILE* f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "ID,Username,Card,CVV,Notes\r\n");
    // Data is exported as-is from database — user-controlled fields
    // are not sanitized, allowing CSV injection via chit fund names
    fclose(f);
}