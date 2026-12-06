//go:build android && cgo

package biometrics

/*
#include <stdint.h>
#include "bridge_android.h"
*/
import "C"

import (
	"runtime"
	"unicode/utf16"
	"unsafe"
)

// androidKeyCapacity bounds one vault key crossing JNI. The key is 32 bytes;
// the room above that only keeps a future longer key from being truncated.
const androidKeyCapacity = 64

// jniBridge implements androidBridge by calling Bridge.java through JNI on a
// thread the JVM runner attaches. It holds no key material between calls.
type jniBridge struct {
	run JVMRunner
}

func (bridge *jniBridge) call(fn func(env, ctx C.uintptr_t) C.int) error {
	return bridge.run(func(_, env, ctx uintptr) error {
		if env == 0 || ctx == 0 {
			return errBridge
		}
		if fn(C.uintptr_t(env), C.uintptr_t(ctx)) != 0 {
			return errBridge
		}
		return nil
	})
}

// javaText is a string as UTF-16 code units, which JNI NewString accepts for
// every character, unlike NewStringUTF's modified UTF-8.
type javaText []uint16

func newJavaText(value string) javaText {
	return javaText(utf16.Encode([]rune(value)))
}

func (text javaText) pointer() *C.uint16_t {
	if len(text) == 0 {
		return nil
	}
	return (*C.uint16_t)(unsafe.Pointer(&text[0]))
}

func (text javaText) length() C.int { return C.int(len(text)) }

func (bridge *jniBridge) status() (bridgeStatus, error) {
	out := C.int(bridgeUnknown)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_status(env, ctx, &out)
	})
	return bridgeStatus(out), err
}

func (bridge *jniBridge) enrolled(alias string) (bool, error) {
	name := newJavaText(alias)
	out := C.int(0)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_enrolled(env, ctx, name.pointer(), name.length(), &out)
	})
	runtime.KeepAlive(name)
	return out == 1, err
}

func (bridge *jniBridge) check(alias string) (bridgeResult, error) {
	name := newJavaText(alias)
	out := C.int(bridgeFailed)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_check(env, ctx, name.pointer(), name.length(), &out)
	})
	runtime.KeepAlive(name)
	return bridgeResult(out), err
}

func (bridge *jniBridge) enroll(
	alias string,
	key []byte,
	prompt promptText,
) (bridgeResult, error) {
	if len(key) == 0 || len(key) > androidKeyCapacity {
		return bridgeFailed, nil
	}
	name := newJavaText(alias)
	title := newJavaText(prompt.title)
	subtitle := newJavaText(prompt.subtitle)
	cancel := newJavaText(prompt.cancel)
	out := C.int(bridgeFailed)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_enroll(
			env, ctx,
			name.pointer(), name.length(),
			unsafe.Pointer(&key[0]), C.int(len(key)),
			title.pointer(), title.length(),
			subtitle.pointer(), subtitle.length(),
			cancel.pointer(), cancel.length(),
			&out,
		)
	})
	runtime.KeepAlive(key)
	runtime.KeepAlive(name)
	runtime.KeepAlive(title)
	runtime.KeepAlive(subtitle)
	runtime.KeepAlive(cancel)
	return bridgeResult(out), err
}

func (bridge *jniBridge) unlock(
	alias string,
	prompt promptText,
) ([]byte, bridgeResult, error) {
	name := newJavaText(alias)
	title := newJavaText(prompt.title)
	subtitle := newJavaText(prompt.subtitle)
	cancel := newJavaText(prompt.cancel)
	buffer := make([]byte, androidKeyCapacity)
	written := C.int(0)
	out := C.int(bridgeFailed)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_unlock(
			env, ctx,
			name.pointer(), name.length(),
			title.pointer(), title.length(),
			subtitle.pointer(), subtitle.length(),
			cancel.pointer(), cancel.length(),
			unsafe.Pointer(&buffer[0]), C.int(len(buffer)), &written,
			&out,
		)
	})
	runtime.KeepAlive(name)
	runtime.KeepAlive(title)
	runtime.KeepAlive(subtitle)
	runtime.KeepAlive(cancel)

	result := bridgeResult(out)
	size := int(written)
	if err != nil || result != bridgeOK || size <= 0 || size > len(buffer) {
		wipeBytes(buffer)
		runtime.KeepAlive(buffer)
		if err == nil && result == bridgeOK {
			result = bridgeFailed
		}
		return nil, result, err
	}
	key := make([]byte, size)
	copy(key, buffer[:size])
	// The staging buffer held the key; clear it rather than leave a second
	// copy for the garbage collector to release at its convenience.
	wipeBytes(buffer)
	runtime.KeepAlive(buffer)
	return key, bridgeOK, nil
}

func (bridge *jniBridge) unenroll(alias string) error {
	name := newJavaText(alias)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_unenroll(env, ctx, name.pointer(), name.length())
	})
	runtime.KeepAlive(name)
	return err
}

func (bridge *jniBridge) securityLevel(alias string) (bridgeLevel, error) {
	name := newJavaText(alias)
	out := C.int(bridgeLevelUnknown)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_security_level(env, ctx, name.pointer(), name.length(), &out)
	})
	runtime.KeepAlive(name)
	return bridgeLevel(out), err
}

func (bridge *jniBridge) openSettings() (bool, error) {
	out := C.int(0)
	err := bridge.call(func(env, ctx C.uintptr_t) C.int {
		return C.pm_bio_open_settings(env, ctx, &out)
	})
	return out == 1, err
}

var _ androidBridge = (*jniBridge)(nil)
