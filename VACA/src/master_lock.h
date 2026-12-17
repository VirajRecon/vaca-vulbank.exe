#ifndef MASTER_LOCK_H
#define MASTER_LOCK_H
#include <windows.h>

BOOL IsLocked();
BOOL SetLock(BOOL locked);

#endif