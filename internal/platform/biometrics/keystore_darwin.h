//go:build darwin

#ifndef PM_KEYSTORE_DARWIN_H
#define PM_KEYSTORE_DARWIN_H

int pm_biometrics_available(void);
int pm_biometrics_keychain_usable(void);
int pm_biometrics_enrolled(const char *account);
int pm_biometrics_delete(const char *account);
int pm_biometrics_store(const char *account, const void *key, int key_length);
int pm_biometrics_load(const char *account, const char *reason, void *out_key,
                       int capacity, int *out_length);

int pm_biometrics_authenticate(const char *reason);
int pm_keychain_usable(void);
int pm_keychain_plain_exists(const char *account);
int pm_keychain_plain_store(const char *account, const void *key,
                            int key_length);
int pm_keychain_plain_load(const char *account, void *out_key, int capacity,
                           int *out_length);
int pm_keychain_plain_delete(const char *account);

#endif
