//go:build windows

#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Security_Credentials_UI

#include <windows.h>
#include <roapi.h>
#include <winstring.h>
#include <asyncinfo.h>
#include <windows.security.credentials.ui.h>

#include "keystore_windows.h"

static HRESULT pm_wait_for_operation(IUnknown *operation) {
    IAsyncInfo *info = NULL;
    AsyncStatus status = Started;
    HRESULT result = IUnknown_QueryInterface(
        operation, &IID_IAsyncInfo, (void **)&info
    );
    if (FAILED(result)) {
        return result;
    }

    while (status == Started) {
        result = IAsyncInfo_get_Status(info, &status);
        if (FAILED(result)) {
            IAsyncInfo_Release(info);
            return result;
        }
        if (status == Started) {
            Sleep(10);
        }
    }

    if (status == Error) {
        HRESULT error_code = E_FAIL;
        result = IAsyncInfo_get_ErrorCode(info, &error_code);
        if (SUCCEEDED(result)) {
            result = error_code;
        }
    } else if (status == Canceled) {
        result = E_ABORT;
    } else if (status == Completed) {
        result = S_OK;
    } else {
        result = E_UNEXPECTED;
    }
    IAsyncInfo_Release(info);
    return result;
}

static void pm_close_operation(IUnknown *operation) {
    IAsyncInfo *info = NULL;
    if (operation == NULL) {
        return;
    }
    if (SUCCEEDED(IUnknown_QueryInterface(
            operation, &IID_IAsyncInfo, (void **)&info
        ))) {
        IAsyncInfo_Close(info);
        IAsyncInfo_Release(info);
    }
}

static HRESULT pm_get_verifier_factory(
    IUserConsentVerifierStatics **factory,
    HSTRING *class_name
) {
    HRESULT result = WindowsCreateString(
        RuntimeClass_Windows_Security_Credentials_UI_UserConsentVerifier,
        (UINT32)wcslen(
            RuntimeClass_Windows_Security_Credentials_UI_UserConsentVerifier
        ),
        class_name
    );
    if (FAILED(result)) {
        return result;
    }
    result = RoGetActivationFactory(
        *class_name,
        &IID_IUserConsentVerifierStatics,
        (void **)factory
    );
    if (FAILED(result)) {
        WindowsDeleteString(*class_name);
        *class_name = NULL;
    }
    return result;
}

int pm_windows_hello_available(void) {
    HSTRING class_name = NULL;
    IUserConsentVerifierStatics *factory = NULL;
    IAsyncOperation_UserConsentVerifierAvailability *operation = NULL;
    UserConsentVerifierAvailability availability =
        UserConsentVerifierAvailability_DeviceNotPresent;
    int initialized = 0;
    int available = 0;

    HRESULT result = RoInitialize(RO_INIT_MULTITHREADED);
    if (result == S_OK || result == S_FALSE) {
        initialized = 1;
    } else {
        return 0;
    }

    result = pm_get_verifier_factory(&factory, &class_name);
    if (FAILED(result)) {
        goto cleanup;
    }
    result = IUserConsentVerifierStatics_CheckAvailabilityAsync(
        factory, &operation
    );
    if (FAILED(result)) {
        goto cleanup;
    }
    result = pm_wait_for_operation((IUnknown *)operation);
    if (FAILED(result)) {
        goto cleanup;
    }
    result = IAsyncOperation_UserConsentVerifierAvailability_GetResults(
        operation, &availability
    );
    if (SUCCEEDED(result) &&
        availability == UserConsentVerifierAvailability_Available) {
        available = 1;
    }

cleanup:
    pm_close_operation((IUnknown *)operation);
    if (operation != NULL) {
        IAsyncOperation_UserConsentVerifierAvailability_Release(operation);
    }
    if (factory != NULL) {
        IUserConsentVerifierStatics_Release(factory);
    }
    if (class_name != NULL) {
        WindowsDeleteString(class_name);
    }
    if (initialized) {
        RoUninitialize();
    }
    return available;
}

int pm_windows_hello_verify(const wchar_t *reason, uint32_t reason_length) {
    HSTRING class_name = NULL;
    HSTRING prompt = NULL;
    IUserConsentVerifierStatics *factory = NULL;
    IAsyncOperation_UserConsentVerificationResult *operation = NULL;
    UserConsentVerificationResult verification =
        UserConsentVerificationResult_Canceled;
    int initialized = 0;
    int status = PM_WINDOWS_HELLO_NATIVE_ERROR;

    HRESULT result = RoInitialize(RO_INIT_MULTITHREADED);
    if (result == S_OK || result == S_FALSE) {
        initialized = 1;
    } else {
        return PM_WINDOWS_HELLO_UNAVAILABLE;
    }

    result = pm_get_verifier_factory(&factory, &class_name);
    if (FAILED(result)) {
        status = PM_WINDOWS_HELLO_UNAVAILABLE;
        goto cleanup;
    }
    result = WindowsCreateString(reason, reason_length, &prompt);
    if (FAILED(result)) {
        goto cleanup;
    }
    result = IUserConsentVerifierStatics_RequestVerificationAsync(
        factory, prompt, &operation
    );
    if (FAILED(result)) {
        goto cleanup;
    }
    result = pm_wait_for_operation((IUnknown *)operation);
    if (FAILED(result)) {
        status = PM_WINDOWS_HELLO_AUTHENTICATION_FAILED;
        goto cleanup;
    }
    result = IAsyncOperation_UserConsentVerificationResult_GetResults(
        operation, &verification
    );
    if (FAILED(result)) {
        goto cleanup;
    }

    switch (verification) {
    case UserConsentVerificationResult_Verified:
        status = PM_WINDOWS_HELLO_OK;
        break;
    case UserConsentVerificationResult_DeviceNotPresent:
    case UserConsentVerificationResult_NotConfiguredForUser:
    case UserConsentVerificationResult_DisabledByPolicy:
        status = PM_WINDOWS_HELLO_UNAVAILABLE;
        break;
    case UserConsentVerificationResult_DeviceBusy:
    case UserConsentVerificationResult_RetriesExhausted:
    case UserConsentVerificationResult_Canceled:
    default:
        status = PM_WINDOWS_HELLO_AUTHENTICATION_FAILED;
        break;
    }

cleanup:
    pm_close_operation((IUnknown *)operation);
    if (operation != NULL) {
        IAsyncOperation_UserConsentVerificationResult_Release(operation);
    }
    if (prompt != NULL) {
        WindowsDeleteString(prompt);
    }
    if (factory != NULL) {
        IUserConsentVerifierStatics_Release(factory);
    }
    if (class_name != NULL) {
        WindowsDeleteString(class_name);
    }
    if (initialized) {
        RoUninitialize();
    }
    return status;
}
