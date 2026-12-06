//go:build windows && cgo

package biometrics

/*
#cgo windows LDFLAGS: -lruntimeobject
#include "keystore_windows.h"
*/
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsHelloRegistryPath  = `Software\Syntrope\PasswordManager\Biometrics`
	availabilityCacheLifetime = 10 * time.Second
)

type nativeWindowsHelloBackend struct {
	mu              sync.Mutex
	available       bool
	availabilitySet time.Time
}

func (backend *nativeWindowsHelloBackend) Available() bool {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if time.Since(backend.availabilitySet) < availabilityCacheLifetime {
		return backend.available
	}
	backend.available = C.pm_windows_hello_available() == 1
	backend.availabilitySet = time.Now()
	return backend.available
}

func (backend *nativeWindowsHelloBackend) CredentialExists(target string) bool {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		windowsHelloRegistryPath,
		registry.QUERY_VALUE,
	)
	if err != nil {
		return false
	}
	defer key.Close()

	protected, _, err := key.GetBinaryValue(windowsHelloValueName(target))
	wipeWindowsBuffer(protected)
	return err == nil
}

func (backend *nativeWindowsHelloBackend) StoreCredential(
	target string,
	key []byte,
) error {
	protected, err := protectWindowsData(key)
	if err != nil {
		return fmt.Errorf("protect Windows Hello vault key: %w", err)
	}
	defer wipeWindowsBuffer(protected)

	registryKey, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		windowsHelloRegistryPath,
		registry.SET_VALUE,
	)
	if err != nil {
		return fmt.Errorf("open Windows Hello key storage: %w", err)
	}
	defer registryKey.Close()
	if err := registryKey.SetBinaryValue(
		windowsHelloValueName(target),
		protected,
	); err != nil {
		return fmt.Errorf("save Windows Hello vault key: %w", err)
	}
	return nil
}

func (backend *nativeWindowsHelloBackend) Verify(reason string) error {
	encoded, err := windows.UTF16FromString(reason)
	if err != nil {
		return ErrAuthenticationFailed
	}
	status := C.pm_windows_hello_verify(
		(*C.wchar_t)(unsafe.Pointer(&encoded[0])),
		C.uint32_t(len(encoded)-1),
	)
	runtime.KeepAlive(encoded)
	switch status {
	case C.PM_WINDOWS_HELLO_OK:
		return nil
	case C.PM_WINDOWS_HELLO_UNAVAILABLE:
		return ErrUnavailable
	case C.PM_WINDOWS_HELLO_AUTHENTICATION_FAILED:
		return ErrAuthenticationFailed
	default:
		return ErrAuthenticationFailed
	}
}

func (backend *nativeWindowsHelloBackend) LoadCredential(
	target string,
) ([]byte, error) {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		windowsHelloRegistryPath,
		registry.QUERY_VALUE,
	)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, fmt.Errorf("open Windows Hello key storage: %w", err)
	}
	defer key.Close()

	protected, _, err := key.GetBinaryValue(windowsHelloValueName(target))
	if errors.Is(err, registry.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, fmt.Errorf("read Windows Hello vault key: %w", err)
	}
	defer wipeWindowsBuffer(protected)

	plaintext, err := unprotectWindowsData(protected)
	if err != nil {
		return nil, fmt.Errorf("unprotect Windows Hello vault key: %w", err)
	}
	return plaintext, nil
}

func (backend *nativeWindowsHelloBackend) DeleteCredential(
	target string,
) error {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		windowsHelloRegistryPath,
		registry.SET_VALUE,
	)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open Windows Hello key storage: %w", err)
	}
	defer key.Close()
	err = key.DeleteValue(windowsHelloValueName(target))
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove Windows Hello vault key: %w", err)
	}
	return nil
}

func windowsHelloValueName(target string) string {
	sum := sha256.Sum256([]byte(target))
	return hex.EncodeToString(sum[:])
}

func protectWindowsData(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, ErrAuthenticationFailed
	}
	input := windows.DataBlob{
		Size: uint32(len(plaintext)),
		Data: &plaintext[0],
	}
	var output windows.DataBlob
	if err := windows.CryptProtectData(
		&input,
		nil,
		nil,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&output,
	); err != nil {
		runtime.KeepAlive(plaintext)
		return nil, err
	}
	runtime.KeepAlive(plaintext)
	return copyAndFreeWindowsBlob(output)
}

func unprotectWindowsData(protected []byte) ([]byte, error) {
	if len(protected) == 0 {
		return nil, ErrNotEnrolled
	}
	input := windows.DataBlob{
		Size: uint32(len(protected)),
		Data: &protected[0],
	}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(
		&input,
		nil,
		nil,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&output,
	); err != nil {
		runtime.KeepAlive(protected)
		return nil, err
	}
	runtime.KeepAlive(protected)
	return copyAndFreeWindowsBlob(output)
}

func copyAndFreeWindowsBlob(blob windows.DataBlob) ([]byte, error) {
	if blob.Data == nil {
		return nil, ErrAuthenticationFailed
	}
	native := unsafe.Slice(blob.Data, int(blob.Size))
	if len(native) == 0 {
		if _, err := windows.LocalFree(
			windows.Handle(uintptr(unsafe.Pointer(blob.Data))),
		); err != nil {
			return nil, err
		}
		return nil, ErrAuthenticationFailed
	}
	result := append([]byte(nil), native...)
	wipeWindowsBuffer(native)
	if _, err := windows.LocalFree(
		windows.Handle(uintptr(unsafe.Pointer(blob.Data))),
	); err != nil {
		wipeWindowsBuffer(result)
		return nil, err
	}
	return result, nil
}

func wipeWindowsBuffer(data []byte) {
	for index := range data {
		data[index] = 0
	}
	runtime.KeepAlive(data)
}

// New returns a Windows Hello key store backed by current-user DPAPI.
func New() KeyStore {
	return windowsHelloKeyStore{backend: &nativeWindowsHelloBackend{}}
}

var _ windowsHelloBackend = (*nativeWindowsHelloBackend)(nil)
