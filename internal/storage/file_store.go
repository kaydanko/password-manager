package storage

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	privateDirectoryMode fs.FileMode = 0o700
	privateFileMode      fs.FileMode = 0o600
	maxVaultNameLength               = 200
	rootLockFilename                 = ".pm-root.lock"
)

// Sentinel errors returned by FileStore. The three publication outcomes are
// deliberately distinct: callers must be able to tell "nothing was written"
// from "written but not confirmed durable". See
// docs/adr/0008-atomic-publication-with-revision-cas.md.
var (
	// ErrVaultNotFound means no vault exists under that name.
	ErrVaultNotFound = errors.New("vault file not found")
	// ErrVaultAlreadyExists means Create found an existing vault.
	ErrVaultAlreadyExists = errors.New("vault file already exists")
	// ErrVaultFileTooLarge means the file exceeded the largest structurally
	// valid PMV1 container. It is reported before the file is read into
	// memory.
	ErrVaultFileTooLarge = errors.New("vault file is too large")
	// ErrVaultFileEmpty means the file exists but has zero length.
	ErrVaultFileEmpty = errors.New("vault file is empty")
	// ErrUnsafeVaultPath means the path escaped the vault root, was a
	// symlink, used a reserved internal name, or changed identity mid-open.
	ErrUnsafeVaultPath = errors.New("unsafe vault path")
	// ErrVaultNotRegular means the path resolved to something other than a
	// regular file.
	ErrVaultNotRegular = errors.New("vault path is not a regular file")
	// ErrConcurrentModification means the on-disk revision no longer matched
	// the expected one. Nothing was published, and the caller's in-memory
	// state is still authoritative and still dirty.
	ErrConcurrentModification = errors.New(
		"vault was modified by another process",
	)
	// ErrDurabilityUncertain means the new primary IS visible and its
	// returned revision is committed, but a later durability step failed.
	// Callers should adopt the revision and warn the user.
	ErrDurabilityUncertain = errors.New(
		"vault publication succeeded but durability is uncertain",
	)
	// ErrPartialPublication means a backup name changed but the primary did
	// not. The existing primary and its key session remain authoritative.
	ErrPartialPublication = errors.New(
		"vault backup was published but the primary was not",
	)
)

// Revision is an opaque fingerprint of one exact encrypted container. It is
// used as an optimistic-concurrency token and does not reveal plaintext.
type Revision [sha256.Size]byte

// ContainerRevision returns the revision token for container.
func ContainerRevision(container []byte) Revision {
	return sha256.Sum256(container)
}

// PublicationError describes an error after at least one destination name was
// published. PrimaryCommitted reports whether the primary vault name already
// refers to the requested new container.
type PublicationError struct {
	Operation        string
	PrimaryCommitted bool
	Err              error
}

func (err *PublicationError) Error() string {
	if err == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s: %v", err.Operation, err.Err)
}

func (err *PublicationError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.Err
}

// Is maps a PublicationError onto the sentinel matching how far publication
// actually got, so callers can use errors.Is without inspecting the struct.
func (err *PublicationError) Is(target error) bool {
	if target == ErrDurabilityUncertain {
		return err != nil && err.PrimaryCommitted
	}
	if target == ErrPartialPublication {
		return err != nil && !err.PrimaryCommitted
	}
	return false
}

// FileStore persists authenticated PMV1 containers beneath one fixed root
// directory. It never accepts a path, only a validated single file name.
type FileStore struct {
	mu           sync.RWMutex
	root         *os.Root
	rootPath     string
	beforeRename func(temporaryName, targetName string) error
	afterRename  func(temporaryName, targetName string) error
	beforeLock   func()
	afterLock    func()
}

// NewFileStore creates root with private permissions when necessary and opens
// it as an os.Root. os.Root keeps every later filesystem operation confined
// beneath this directory, including when symbolic links are encountered.
func NewFileStore(rootPath string) (*FileStore, error) {
	if strings.TrimSpace(rootPath) == "" {
		return nil, fmt.Errorf("%w: root directory is empty", ErrUnsafeVaultPath)
	}

	absoluteRoot, err := filepath.Abs(rootPath)
	if err != nil {
		return nil, fmt.Errorf("resolve vault root: %w", err)
	}
	if err := os.MkdirAll(absoluteRoot, privateDirectoryMode); err != nil {
		return nil, fmt.Errorf("create vault root: %w", err)
	}
	info, err := os.Stat(absoluteRoot)
	if err != nil {
		return nil, fmt.Errorf("inspect vault root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: root is not a directory", ErrUnsafeVaultPath)
	}
	if err := os.Chmod(absoluteRoot, privateDirectoryMode); err != nil {
		return nil, fmt.Errorf("set vault root permissions: %w", err)
	}

	root, err := os.OpenRoot(absoluteRoot)
	if err != nil {
		return nil, fmt.Errorf("open vault root: %w", err)
	}
	return &FileStore{root: root, rootPath: absoluteRoot}, nil
}

// RootPath returns the absolute root directory used by the store.
func (store *FileStore) RootPath() string {
	if store == nil {
		return ""
	}
	return store.rootPath
}

// Close releases the root directory handle.
func (store *FileStore) Close() error {
	if store == nil {
		return nil
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if store.root == nil {
		return nil
	}
	err := store.root.Close()
	store.root = nil
	return err
}

// SafeVaultFilename validates that name is one portable filename, not a path,
// and returns it unchanged.
func SafeVaultFilename(name string) (string, error) {
	if name == "" || len(name) > maxVaultNameLength {
		return "", fmt.Errorf("%w: invalid filename length", ErrUnsafeVaultPath)
	}
	if name == "." || strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: dot traversal is not allowed", ErrUnsafeVaultPath)
	}
	lowerName := strings.ToLower(name)
	if strings.HasPrefix(lowerName, ".pm-") ||
		strings.HasSuffix(lowerName, ".backup") {
		return "", fmt.Errorf(
			"%w: reserved internal filename",
			ErrUnsafeVaultPath,
		)
	}
	if filepath.IsAbs(name) ||
		strings.ContainsAny(name, `/\:`) ||
		looksLikeWindowsVolume(name) {
		return "", fmt.Errorf("%w: paths and volume names are not allowed", ErrUnsafeVaultPath)
	}
	if strings.TrimRight(name, " .") != name {
		return "", fmt.Errorf("%w: trailing spaces and dots are not portable", ErrUnsafeVaultPath)
	}
	for _, character := range name {
		if character < 0x20 || character == 0x7f {
			return "", fmt.Errorf("%w: control characters are not allowed", ErrUnsafeVaultPath)
		}
	}
	if isWindowsDeviceName(name) {
		return "", fmt.Errorf("%w: reserved device name", ErrUnsafeVaultPath)
	}
	return name, nil
}

func looksLikeWindowsVolume(name string) bool {
	return len(name) >= 2 &&
		((name[0] >= 'a' && name[0] <= 'z') ||
			(name[0] >= 'A' && name[0] <= 'Z')) &&
		name[1] == ':'
}

func isWindowsDeviceName(name string) bool {
	base := strings.ToUpper(name)
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CLOCK$":
		return true
	}
	if len(base) == 4 &&
		(base[:3] == "COM" || base[:3] == "LPT") &&
		base[3] >= '1' && base[3] <= '9' {
		return true
	}
	return false
}

// Create atomically stores a new PMV1 vault and returns its revision. It never
// creates a backup for an initial version.
func (store *FileStore) Create(
	name string,
	container []byte,
) (Revision, error) {
	safeName, err := SafeVaultFilename(name)
	if err != nil {
		return Revision{}, err
	}
	if _, err := parseContainer(container); err != nil {
		return Revision{}, err
	}
	revision := ContainerRevision(container)

	store.mu.RLock()
	defer store.mu.RUnlock()
	if err := store.ensureOpenLocked(); err != nil {
		return Revision{}, err
	}
	err = store.withRootLockLocked(func() error {
		exists, err := store.existsLocked(safeName)
		if err != nil {
			return err
		}
		if exists {
			return ErrVaultAlreadyExists
		}
		published, err := store.atomicWriteLocked(
			safeName,
			container,
			false,
		)
		if err != nil && published {
			return &PublicationError{
				Operation:        "create vault",
				PrimaryCommitted: true,
				Err:              err,
			}
		}
		return err
	})
	if err != nil {
		if errors.Is(err, ErrDurabilityUncertain) {
			return revision, err
		}
		return Revision{}, err
	}
	return revision, nil
}

// Save atomically replaces an existing vault. Before replacement, the current
// valid ciphertext is itself atomically written to name+".backup".
func (store *FileStore) Save(
	name string,
	container []byte,
	expected Revision,
) (Revision, error) {
	safeName, err := SafeVaultFilename(name)
	if err != nil {
		return Revision{}, err
	}
	if _, err := parseContainer(container); err != nil {
		return Revision{}, err
	}
	revision := ContainerRevision(container)

	store.mu.RLock()
	defer store.mu.RUnlock()
	if err := store.ensureOpenLocked(); err != nil {
		return Revision{}, err
	}
	err = store.withRootLockLocked(func() error {
		previous, err := store.loadLocked(safeName)
		if err != nil {
			return err
		}
		if ContainerRevision(previous) != expected {
			return ErrConcurrentModification
		}
		backupPublished, err := store.atomicWriteLocked(
			safeName+".backup",
			previous,
			true,
		)
		if err != nil {
			if backupPublished {
				return &PublicationError{
					Operation: "sync vault backup",
					Err:       err,
				}
			}
			return fmt.Errorf("write vault backup: %w", err)
		}
		primaryPublished, err := store.atomicWriteLocked(
			safeName,
			container,
			true,
		)
		if err != nil {
			return &PublicationError{
				Operation:        "replace vault",
				PrimaryCommitted: primaryPublished,
				Err:              err,
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrDurabilityUncertain) {
			return revision, err
		}
		return Revision{}, err
	}
	return revision, nil
}

// ReplacePassword publishes two independently encrypted containers under the
// new password: one as the backup and one as the primary.
func (store *FileStore) ReplacePassword(
	name string,
	backupContainer, primaryContainer []byte,
	expected Revision,
) (Revision, error) {
	safeName, err := SafeVaultFilename(name)
	if err != nil {
		return Revision{}, err
	}
	if _, err := parseContainer(backupContainer); err != nil {
		return Revision{}, err
	}
	if _, err := parseContainer(primaryContainer); err != nil {
		return Revision{}, err
	}
	revision := ContainerRevision(primaryContainer)

	store.mu.RLock()
	defer store.mu.RUnlock()
	if err := store.ensureOpenLocked(); err != nil {
		return Revision{}, err
	}
	err = store.withRootLockLocked(func() error {
		previous, err := store.loadLocked(safeName)
		if err != nil {
			return err
		}
		if ContainerRevision(previous) != expected {
			return ErrConcurrentModification
		}
		backupPublished, err := store.atomicWriteLocked(
			safeName+".backup",
			backupContainer,
			true,
		)
		if err != nil {
			if backupPublished {
				return &PublicationError{
					Operation: "publish new-password backup",
					Err:       err,
				}
			}
			return fmt.Errorf("write new-password backup: %w", err)
		}
		primaryPublished, err := store.atomicWriteLocked(
			safeName,
			primaryContainer,
			true,
		)
		if err != nil {
			return &PublicationError{
				Operation:        "publish new-password primary",
				PrimaryCommitted: primaryPublished,
				Err:              err,
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrDurabilityUncertain) {
			return revision, err
		}
		return Revision{}, err
	}
	return revision, nil
}

// Destroy permanently removes a vault and its backup, and reports success when
// neither existed.
//
// This is the storage half of the only exit from a forgotten master password.
// The key is derived from that password alone, so an unopenable container can
// never be read again by anyone, including this application; erasing it is the
// sole way to make the name available to Create. Callers must have confirmed
// the data loss with the user first.
func (store *FileStore) Destroy(name string) error {
	safeName, err := SafeVaultFilename(name)
	if err != nil {
		return err
	}

	store.mu.RLock()
	defer store.mu.RUnlock()
	if err := store.ensureOpenLocked(); err != nil {
		return err
	}
	return store.withRootLockLocked(func() error {
		// The backup goes first. A crash between the two removals then leaves
		// the primary alone, which Load and Open still handle, rather than a
		// backup whose primary is gone.
		if err := store.removeLocked(safeName + ".backup"); err != nil {
			return err
		}
		if err := store.removeLocked(safeName); err != nil {
			return err
		}
		if err := syncRootDirectory(store.root); err != nil {
			return fmt.Errorf("sync vault directory: %w", err)
		}
		return nil
	})
}

func (store *FileStore) removeLocked(name string) error {
	info, err := store.root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect vault file: %w", err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: symbolic link", ErrUnsafeVaultPath)
	}
	if !info.Mode().IsRegular() {
		return ErrVaultNotRegular
	}
	if err := store.root.Remove(name); err != nil &&
		!errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove vault file: %w", err)
	}
	return nil
}

// Load reads and structurally validates a PMV1 container. The file size is
// checked before allocation and the returned revision identifies its bytes.
func (store *FileStore) Load(name string) ([]byte, Revision, error) {
	safeName, err := SafeVaultFilename(name)
	if err != nil {
		return nil, Revision{}, err
	}

	store.mu.RLock()
	defer store.mu.RUnlock()
	if err := store.ensureOpenLocked(); err != nil {
		return nil, Revision{}, err
	}
	var container []byte
	err = store.withRootLockLocked(func() error {
		container, err = store.loadLocked(safeName)
		return err
	})
	if err != nil {
		return nil, Revision{}, err
	}
	return container, ContainerRevision(container), nil
}

func (store *FileStore) ensureOpenLocked() error {
	if store == nil || store.root == nil {
		return fs.ErrClosed
	}
	return nil
}

func (store *FileStore) existsLocked(name string) (bool, error) {
	info, err := store.root.Lstat(name)
	if err == nil {
		if info.Mode()&fs.ModeSymlink != 0 {
			return false, fmt.Errorf("%w: symbolic link", ErrUnsafeVaultPath)
		}
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("inspect vault file: %w", err)
}

func (store *FileStore) withRootLockLocked(operation func() error) error {
	linkInfo, err := store.root.Lstat(rootLockFilename)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect root lock: %w", err)
	}
	if err == nil && linkInfo.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: symbolic link lock", ErrUnsafeVaultPath)
	}

	file, err := store.root.OpenFile(
		rootLockFilename,
		os.O_CREATE|os.O_RDWR,
		privateFileMode,
	)
	if err != nil {
		return fmt.Errorf("open root lock: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(privateFileMode); err != nil {
		return fmt.Errorf("set root lock permissions: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect open root lock: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: lock is not a regular file", ErrUnsafeVaultPath)
	}
	if store.beforeLock != nil {
		store.beforeLock()
	}
	if err := lockFileExclusive(file); err != nil {
		return fmt.Errorf("lock root: %w", err)
	}
	defer func() {
		_ = unlockFile(file)
	}()
	if store.afterLock != nil {
		store.afterLock()
	}
	linkInfo, err = store.root.Lstat(rootLockFilename)
	if err != nil {
		return fmt.Errorf("reinspect root lock: %w", err)
	}
	if linkInfo.Mode()&fs.ModeSymlink != 0 ||
		!os.SameFile(linkInfo, info) {
		return fmt.Errorf(
			"%w: root lock changed while opening",
			ErrUnsafeVaultPath,
		)
	}
	return operation()
}

func (store *FileStore) loadLocked(name string) ([]byte, error) {
	linkInfo, err := store.root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrVaultNotFound
		}
		return nil, fmt.Errorf("inspect vault file: %w", err)
	}
	if linkInfo.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: symbolic link", ErrUnsafeVaultPath)
	}

	file, err := store.root.Open(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrVaultNotFound
		}
		return nil, fmt.Errorf("open vault file: %w", err)
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect open vault file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, ErrVaultNotRegular
	}
	if !os.SameFile(linkInfo, info) {
		return nil, fmt.Errorf("%w: vault changed while opening", ErrUnsafeVaultPath)
	}
	if info.Size() == 0 {
		return nil, ErrVaultFileEmpty
	}
	if info.Size() > int64(MaxContainerLength) {
		return nil, ErrVaultFileTooLarge
	}

	container := make([]byte, int(info.Size()))
	if _, err := io.ReadFull(file, container); err != nil {
		return nil, fmt.Errorf("%w: truncated while reading", ErrInvalidFormat)
	}
	var trailing [1]byte
	count, err := file.Read(trailing[:])
	if count != 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return nil, fmt.Errorf("%w: file changed while reading", ErrInvalidFormat)
	}
	if _, err := parseContainer(container); err != nil {
		return nil, err
	}
	return container, nil
}

func (store *FileStore) atomicWriteLocked(
	name string,
	data []byte,
	replace bool,
) (published bool, err error) {
	temporaryName, file, err := store.createTemporaryLocked()
	if err != nil {
		return false, err
	}
	cleanup := true
	defer func() {
		if file != nil {
			_ = file.Close()
		}
		if cleanup {
			_ = store.root.Remove(temporaryName)
		}
	}()

	if err := writeFull(file, data); err != nil {
		return false, fmt.Errorf("write temporary vault: %w", err)
	}
	if err := file.Sync(); err != nil {
		return false, fmt.Errorf("sync temporary vault: %w", err)
	}
	if err := file.Close(); err != nil {
		return false, fmt.Errorf("close temporary vault: %w", err)
	}
	file = nil

	if store.beforeRename != nil {
		if err := store.beforeRename(temporaryName, name); err != nil {
			return false, err
		}
	}
	if replace {
		if err := replaceFileAtomic(
			store.root,
			store.rootPath,
			temporaryName,
			name,
		); err != nil {
			return false, fmt.Errorf("atomically replace vault: %w", err)
		}
		cleanup = false
	} else {
		created, createErr := publishNewFileAtomic(
			store.root,
			temporaryName,
			name,
		)
		if createErr != nil {
			if errors.Is(createErr, fs.ErrExist) {
				return false, ErrVaultAlreadyExists
			}
			if created {
				return true, createErr
			}
			return false, fmt.Errorf(
				"atomically create vault: %w",
				createErr,
			)
		}
		cleanup = false
	}
	if store.afterRename != nil {
		if err := store.afterRename(temporaryName, name); err != nil {
			return true, err
		}
	}
	if err := syncRootDirectory(store.root); err != nil {
		return true, fmt.Errorf("sync vault directory: %w", err)
	}
	return true, nil
}

func (store *FileStore) createTemporaryLocked() (string, *os.File, error) {
	for attempt := 0; attempt < 32; attempt++ {
		randomBytes := make([]byte, 16)
		if _, err := rand.Read(randomBytes); err != nil {
			return "", nil, fmt.Errorf("generate temporary vault name: %w", err)
		}
		name := ".pmv-" + hex.EncodeToString(randomBytes) + ".tmp"
		file, err := store.root.OpenFile(
			name,
			os.O_WRONLY|os.O_CREATE|os.O_EXCL,
			privateFileMode,
		)
		if err == nil {
			if err := file.Chmod(privateFileMode); err != nil {
				_ = file.Close()
				_ = store.root.Remove(name)
				return "", nil, fmt.Errorf(
					"set temporary vault permissions: %w",
					err,
				)
			}
			return name, file, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", nil, fmt.Errorf("create temporary vault: %w", err)
		}
	}
	return "", nil, fmt.Errorf("create temporary vault: too many name collisions")
}

func writeFull(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
