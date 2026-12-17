#include "master_lock.h"
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

BOOL IsLocked() {
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, path);
    strcat(path, "\\VulnBank\\lock.cfg");
    FILE* f = fopen(path, "r");
    if (!f) return FALSE;
    char value[16] = {0};
    fgets(value, sizeof(value), f);
    fclose(f);
    return strcmp(value, "LOCKED") == 0;
}

BOOL SetLock(BOOL locked) {
    char path[MAX_PATH];
    SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, path);
    CreateDirectoryA(path, NULL);
    strcat(path, "\\VulnBank\\lock.cfg");
    FILE* f = fopen(path, "w");
    if (!f) return FALSE;
    fprintf(f, "%s", locked ? "LOCKED" : "UNLOCKED");
    fclose(f);
    return TRUE;
}