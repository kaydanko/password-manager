//go:build darwin

// Screen-capture exclusion for macOS.
//
// NSWindowSharingNone tells the window server that this window's contents must
// not be shared. Screenshots, screen recordings, and conferencing screen share
// all go through the window server, so the exclusion is enforced by the OS
// rather than by the capturing application choosing to respect it.
//
// Every call is marshalled onto the main thread. AppKit requires window
// property changes there, and Fyne may invoke this from its own goroutine.

#import <Cocoa/Cocoa.h>

#include "guard_darwin.h"

// pm_screenguard_set applies or removes the exclusion, returning 1 on success.
int pm_screenguard_set(uintptr_t window_handle, int excluded) {
  if (window_handle == 0) {
    return 0;
  }
  @autoreleasepool {
    NSWindow *window = (__bridge NSWindow *)(void *)window_handle;
    NSWindowSharingType sharing =
        excluded ? NSWindowSharingNone : NSWindowSharingReadOnly;
    __block int applied = 0;

    if ([NSThread isMainThread]) {
      [window setSharingType:sharing];
      applied = [window sharingType] == sharing ? 1 : 0;
    } else {
      dispatch_sync(dispatch_get_main_queue(), ^{
        [window setSharingType:sharing];
        applied = [window sharingType] == sharing ? 1 : 0;
      });
    }
    return applied;
  }
}

// pm_screenguard_is_set reads the property back from AppKit, so callers can
// verify the state actually applied instead of trusting a cached flag.
int pm_screenguard_is_set(uintptr_t window_handle) {
  if (window_handle == 0) {
    return 0;
  }
  @autoreleasepool {
    NSWindow *window = (__bridge NSWindow *)(void *)window_handle;
    __block NSWindowSharingType sharing;

    if ([NSThread isMainThread]) {
      sharing = [window sharingType];
    } else {
      dispatch_sync(dispatch_get_main_queue(), ^{
        sharing = [window sharingType];
      });
    }
    return sharing == NSWindowSharingNone ? 1 : 0;
  }
}
