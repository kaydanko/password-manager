package domain

// Settings contains portable, non-platform-specific vault preferences.
//
// Timeout units are explicit so their serialized representation remains
// stable and does not depend on time.Duration's nanosecond representation.
type Settings struct {
	AutoLockTimeoutSeconds       uint32 `json:"auto_lock_timeout_seconds"`
	ClipboardClearTimeoutSeconds uint32 `json:"clipboard_clear_timeout_seconds"`
}
