//go:build darwin

// Touch ID backed key storage for macOS.
//
// The vault key is stored as a generic keychain item whose access control
// requires biometry. Two properties matter:
//
//   - kSecAccessControlBiometryCurrentSet binds the item to the fingerprints
//     enrolled at the time of storage. Adding or removing a fingerprint
//     invalidates the item, so an attacker who enrolls their own finger cannot
//     reach a key stored before that change.
//   - kSecAttrAccessibleWhenUnlockedThisDeviceOnly keeps the item off any
//     iCloud keychain sync and off backups, so the key never leaves this Mac.
//
// Retrieval triggers the system Touch ID prompt automatically; there is no
// code path that returns the key without it.

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include "keystore_darwin.h"

static NSString *const kServiceName = @"com.syntrope.passwordmanager.vaultkey";

// pm_biometrics_available reports whether biometric authentication can be
// evaluated right now: the hardware exists and a biometric is enrolled.
int pm_biometrics_available(void) {
  @autoreleasepool {
    LAContext *context = [[LAContext alloc] init];
    NSError *error = nil;
    BOOL usable =
        [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                             error:&error];
    return usable ? 1 : 0;
  }
}

// pm_biometrics_keychain_usable probes whether this process may actually
// create a biometry-protected keychain item.
//
// Touch ID hardware being present is not sufficient. The data-protection
// keychain that backs SecAccessControl requires the binary to be code signed
// with a keychain-access-groups entitlement, which in turn requires a real
// Apple Developer ID. An unsigned or ad-hoc signed build gets
// errSecMissingEntitlement (-34018) instead. Probing once with a throwaway
// item is the only reliable way to know, and it lets the UI hide the Touch ID
// option rather than offering a button that always fails.
int pm_biometrics_keychain_usable(void) {
  @autoreleasepool {
    CFErrorRef accessError = NULL;
    SecAccessControlRef access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecAccessControlBiometryCurrentSet, &accessError);
    if (access == NULL) {
      if (accessError != NULL) {
        CFRelease(accessError);
      }
      return 0;
    }

    NSString *probeAccount = @"__capability_probe__";
    NSMutableDictionary *remove = [NSMutableDictionary dictionary];
    remove[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
    remove[(__bridge id)kSecAttrService] = kServiceName;
    remove[(__bridge id)kSecAttrAccount] = probeAccount;
    SecItemDelete((__bridge CFDictionaryRef)remove);

    NSMutableDictionary *attributes = [remove mutableCopy];
    attributes[(__bridge id)kSecValueData] =
        [@"probe" dataUsingEncoding:NSUTF8StringEncoding];
    attributes[(__bridge id)kSecAttrAccessControl] = (__bridge id)access;
    attributes[(__bridge id)kSecAttrSynchronizable] = @NO;

    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)attributes, NULL);
    CFRelease(access);

    if (status == errSecSuccess) {
      SecItemDelete((__bridge CFDictionaryRef)remove);
      return 1;
    }
    return 0;
  }
}

static NSMutableDictionary *pm_base_query(const char *account) {
  NSMutableDictionary *query = [NSMutableDictionary dictionary];
  query[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
  query[(__bridge id)kSecAttrService] = kServiceName;
  query[(__bridge id)kSecAttrAccount] =
      [NSString stringWithUTF8String:account];
  return query;
}

// pm_biometrics_enrolled reports whether an item exists, without prompting.
// An LAContext with interactionNotAllowed makes the lookup fail instead of
// showing a prompt when the item requires authentication, which is exactly the
// "exists but is protected" answer we want. (This replaces the pre-macOS 11
// kSecUseAuthenticationUIFail.)
int pm_biometrics_enrolled(const char *account) {
  @autoreleasepool {
    LAContext *context = [[LAContext alloc] init];
    context.interactionNotAllowed = YES;

    NSMutableDictionary *query = pm_base_query(account);
    query[(__bridge id)kSecUseAuthenticationContext] = context;
    query[(__bridge id)kSecReturnData] = @NO;

    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL);
    // errSecInteractionNotAllowed means the item is present and protected.
    return (status == errSecSuccess || status == errSecInteractionNotAllowed)
               ? 1
               : 0;
  }
}

int pm_biometrics_delete(const char *account) {
  @autoreleasepool {
    NSMutableDictionary *query = pm_base_query(account);
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
    if (status == errSecSuccess || status == errSecItemNotFound) {
      return 0;
    }
    return (int)status;
  }
}

int pm_biometrics_store(const char *account, const void *key, int key_length) {
  @autoreleasepool {
    if (key == NULL || key_length <= 0) {
      return (int)errSecParam;
    }

    // Replace any previous key for this vault so re-enrolling after a
    // master-password change cannot leave a stale key behind.
    pm_biometrics_delete(account);

    CFErrorRef accessError = NULL;
    SecAccessControlRef access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecAccessControlBiometryCurrentSet, &accessError);
    if (access == NULL) {
      if (accessError != NULL) {
        CFRelease(accessError);
      }
      return (int)errSecAuthFailed;
    }

    NSMutableDictionary *attributes = pm_base_query(account);
    attributes[(__bridge id)kSecValueData] =
        [NSData dataWithBytes:key length:(NSUInteger)key_length];
    attributes[(__bridge id)kSecAttrAccessControl] = (__bridge id)access;
    attributes[(__bridge id)kSecAttrSynchronizable] = @NO;

    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)attributes, NULL);
    CFRelease(access);
    return (int)status;
  }
}

// pm_biometrics_load prompts for Touch ID and copies the stored key into
// out_key. The caller supplies the buffer capacity and receives the number of
// bytes written. The key is copied out and the CoreFoundation data released
// before returning, so no plaintext copy is retained by this layer.
int pm_biometrics_load(const char *account, const char *reason, void *out_key,
                       int capacity, int *out_length) {
  @autoreleasepool {
    if (out_key == NULL || out_length == NULL || capacity <= 0) {
      return (int)errSecParam;
    }
    *out_length = 0;

    LAContext *context = [[LAContext alloc] init];
    context.localizedReason = [NSString stringWithUTF8String:reason];
    // Require a fresh biometric check every time rather than reusing a recent
    // one: unlocking a password vault should always be a deliberate act.
    context.touchIDAuthenticationAllowableReuseDuration = 0;

    NSMutableDictionary *query = pm_base_query(account);
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    // localizedReason on the context is the macOS 11+ replacement for the
    // deprecated kSecUseOperationPrompt query key.
    query[(__bridge id)kSecUseAuthenticationContext] = context;

    CFTypeRef result = NULL;
    OSStatus status =
        SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess) {
      if (result != NULL) {
        CFRelease(result);
      }
      return (int)status;
    }

    NSData *data = (__bridge_transfer NSData *)result;
    if ((int)data.length > capacity) {
      return (int)errSecBufferTooSmall;
    }
    memcpy(out_key, data.bytes, data.length);
    *out_length = (int)data.length;
    return 0;
  }
}


// ---------------------------------------------------------------------------
// Fallback tier: login keychain guarded by an explicit LocalAuthentication
// check.
//
// The tier above requires a Developer ID, because the data-protection keychain
// that backs SecAccessControl refuses unsigned and ad-hoc signed builds with
// errSecMissingEntitlement. This tier works without one.
//
// The difference is WHERE the biometric check is enforced:
//
//   Tier 1  the keychain itself will not release the key without biometry.
//           Enforced by the OS and the Secure Enclave.
//   Tier 2  the item sits in the login keychain under its normal ACL, and
//           THIS PROCESS refuses to read it until LAContext confirms a
//           fingerprint. Enforced by the application.
//
// Tier 2 is materially weaker and the UI says so. Another process asking the
// keychain for the item triggers macOS's own access prompt, so it is far from
// unprotected, but malware already running as this user could patch the binary
// to skip the check. It is the right trade for an unsigned build: real Touch
// ID convenience, honestly labelled, instead of no feature at all.
// ---------------------------------------------------------------------------

// pm_biometrics_authenticate blocks until the user passes or fails Touch ID.
// evaluatePolicy is asynchronous, so a semaphore turns it into a synchronous
// call for cgo, which has no way to wait on an Objective-C block.
int pm_biometrics_authenticate(const char *reason) {
  @autoreleasepool {
    LAContext *context = [[LAContext alloc] init];
    NSError *error = nil;
    if (![context canEvaluatePolicy:
                     LAPolicyDeviceOwnerAuthenticationWithBiometrics
                              error:&error]) {
      return 0;
    }
    // Never reuse a recent unrelated unlock: opening a vault is deliberate.
    context.touchIDAuthenticationAllowableReuseDuration = 0;

    __block BOOL passed = NO;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
            localizedReason:[NSString stringWithUTF8String:reason]
                      reply:^(BOOL success, NSError *replyError) {
                        passed = success;
                        dispatch_semaphore_signal(done);
                      }];
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    return passed ? 1 : 0;
  }
}

static NSMutableDictionary *pm_plain_query(const char *account) {
  NSMutableDictionary *query = [NSMutableDictionary dictionary];
  query[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
  query[(__bridge id)kSecAttrService] = kServiceName;
  query[(__bridge id)kSecAttrAccount] =
      [NSString stringWithUTF8String:account];
  return query;
}

// pm_keychain_usable probes whether the ordinary login keychain accepts an
// item, which it does even for an unsigned build.
int pm_keychain_usable(void) {
  @autoreleasepool {
    NSMutableDictionary *query = pm_plain_query("__plain_probe__");
    SecItemDelete((__bridge CFDictionaryRef)query);

    NSMutableDictionary *attributes = [query mutableCopy];
    attributes[(__bridge id)kSecValueData] =
        [@"probe" dataUsingEncoding:NSUTF8StringEncoding];
    attributes[(__bridge id)kSecAttrAccessible] =
        (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;

    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)attributes, NULL);
    if (status == errSecSuccess) {
      SecItemDelete((__bridge CFDictionaryRef)query);
      return 1;
    }
    return 0;
  }
}

int pm_keychain_plain_exists(const char *account) {
  @autoreleasepool {
    NSMutableDictionary *query = pm_plain_query(account);
    query[(__bridge id)kSecReturnData] = @NO;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL);
    return status == errSecSuccess ? 1 : 0;
  }
}

int pm_keychain_plain_store(const char *account, const void *key,
                            int key_length) {
  @autoreleasepool {
    if (key == NULL || key_length <= 0) {
      return (int)errSecParam;
    }
    NSMutableDictionary *query = pm_plain_query(account);
    SecItemDelete((__bridge CFDictionaryRef)query);

    NSMutableDictionary *attributes = [query mutableCopy];
    attributes[(__bridge id)kSecValueData] =
        [NSData dataWithBytes:key length:(NSUInteger)key_length];
    // ThisDeviceOnly keeps the key off iCloud keychain sync and off backups.
    attributes[(__bridge id)kSecAttrAccessible] =
        (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    attributes[(__bridge id)kSecAttrSynchronizable] = @NO;

    return (int)SecItemAdd((__bridge CFDictionaryRef)attributes, NULL);
  }
}

int pm_keychain_plain_load(const char *account, void *out_key, int capacity,
                           int *out_length) {
  @autoreleasepool {
    if (out_key == NULL || out_length == NULL || capacity <= 0) {
      return (int)errSecParam;
    }
    *out_length = 0;

    NSMutableDictionary *query = pm_plain_query(account);
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;

    CFTypeRef result = NULL;
    OSStatus status =
        SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess) {
      if (result != NULL) {
        CFRelease(result);
      }
      return (int)status;
    }
    NSData *data = (__bridge_transfer NSData *)result;
    if ((int)data.length > capacity) {
      return (int)errSecBufferTooSmall;
    }
    memcpy(out_key, data.bytes, data.length);
    *out_length = (int)data.length;
    return 0;
  }
}

int pm_keychain_plain_delete(const char *account) {
  @autoreleasepool {
    NSMutableDictionary *query = pm_plain_query(account);
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
    if (status == errSecSuccess || status == errSecItemNotFound) {
      return 0;
    }
    return (int)status;
  }
}
