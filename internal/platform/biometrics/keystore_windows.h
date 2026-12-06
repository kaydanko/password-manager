#ifndef PASSWORD_MANAGER_KEYSTORE_WINDOWS_H
#define PASSWORD_MANAGER_KEYSTORE_WINDOWS_H

#include <stdint.h>
#include <wchar.h>

enum pm_windows_hello_result {
    PM_WINDOWS_HELLO_OK = 0,
    PM_WINDOWS_HELLO_UNAVAILABLE = 1,
    PM_WINDOWS_HELLO_AUTHENTICATION_FAILED = 2,
    PM_WINDOWS_HELLO_NATIVE_ERROR = 3
};

int pm_windows_hello_available(void);
int pm_windows_hello_verify(const wchar_t *reason, uint32_t reason_length);

#endif
