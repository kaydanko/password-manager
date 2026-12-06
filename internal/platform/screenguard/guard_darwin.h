//go:build darwin

#ifndef PM_SCREENGUARD_DARWIN_H
#define PM_SCREENGUARD_DARWIN_H

#include <stdint.h>

// The handle is passed as an integer rather than void* so the Go side never
// has to convert a uintptr into an unsafe.Pointer. The NSWindow belongs to the
// Fyne driver and is not Go-managed memory, but go vet cannot know that, and
// the conversion it warns about is genuinely unsafe in the general case.
int pm_screenguard_set(uintptr_t window_handle, int excluded);
int pm_screenguard_is_set(uintptr_t window_handle);

#endif
