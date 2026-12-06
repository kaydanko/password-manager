#ifndef PM_BIOMETRICS_BRIDGE_ANDROID_H
#define PM_BIOMETRICS_BRIDGE_ANDROID_H

#include <stdint.h>

// Each function calls one static method of
// com.syntrope.passwordmanager.biometric.Bridge. env is the calling thread's
// JNIEnv*, ctx a reference to the Activity. Strings arrive as UTF-16 so that
// no text can trip JNI's modified-UTF-8 rules. Every function returns 0 when
// the call was made and its result written to *out, and -1 when JNI failed
// (bridge class missing, unexpected exception); a pending Java exception is
// always cleared before returning.

int pm_bio_status(uintptr_t env, uintptr_t ctx, int *out);

int pm_bio_enrolled(uintptr_t env, uintptr_t ctx,
	const uint16_t *alias, int alias_length, int *out);

int pm_bio_check(uintptr_t env, uintptr_t ctx,
	const uint16_t *alias, int alias_length, int *out);

int pm_bio_enroll(uintptr_t env, uintptr_t ctx,
	const uint16_t *alias, int alias_length,
	const void *key, int key_length,
	const uint16_t *title, int title_length,
	const uint16_t *subtitle, int subtitle_length,
	const uint16_t *cancel, int cancel_length,
	int *out);

int pm_bio_unlock(uintptr_t env, uintptr_t ctx,
	const uint16_t *alias, int alias_length,
	const uint16_t *title, int title_length,
	const uint16_t *subtitle, int subtitle_length,
	const uint16_t *cancel, int cancel_length,
	void *buffer, int capacity, int *written,
	int *out);

int pm_bio_unenroll(uintptr_t env, uintptr_t ctx,
	const uint16_t *alias, int alias_length);

int pm_bio_security_level(uintptr_t env, uintptr_t ctx,
	const uint16_t *alias, int alias_length, int *out);

int pm_bio_open_settings(uintptr_t env, uintptr_t ctx, int *out);

#endif
