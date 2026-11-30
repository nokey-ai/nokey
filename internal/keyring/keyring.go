package keyring

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/nokey-ai/nokey/internal/sensitive"

	"github.com/byteness/keyring"
	"github.com/nokey-ai/nokey/internal/auth"
	"github.com/nokey-ai/nokey/internal/env"
	"golang.org/x/term"
)

var secretNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]*$`)

// ValidateSecretName checks that a secret name is well-formed.
// Names must match [A-Za-z0-9_][A-Za-z0-9_.-]*, be at most 128 chars,
// must not use the reserved __nokey_ prefix, and must not be an
// environment variable that steers a command (env.ReservedSecretName).
func ValidateSecretName(name string) error {
	if name == "" {
		return fmt.Errorf("secret name cannot be empty")
	}
	if len(name) > 128 {
		return fmt.Errorf("secret name too long (max 128 characters)")
	}
	if strings.HasPrefix(name, "__nokey_") {
		return fmt.Errorf("secret name cannot use reserved prefix '__nokey_'")
	}
	if !secretNameRe.MatchString(name) {
		return fmt.Errorf("invalid secret name %q: must match [A-Za-z0-9_][A-Za-z0-9_.\\-]*", name)
	}
	if env.ReservedSecretName(name) {
		return ReservedNameError(name)
	}
	return nil
}

// ReservedNameError explains why a secret can't be named, or injected as,
// name: see env.ReservedSecretName.
func ReservedNameError(name string) error {
	return fmt.Errorf("secret name %q is reserved: injected as an environment variable it would change which code a command runs or where it connects; use another name (nokey rename can move an existing secret)", name)
}

// Store wraps the keyring library and provides nokey-specific functionality
type Store struct {
	ring        keyring.Keyring
	serviceName string
	mu          sync.RWMutex // guards cache
	cache       map[string]keyring.Item

	// trustBuild, when set, runs once before the first secret is read so
	// the running build, and the releases signed with Developer ID after
	// it, can read the dedicated keychain without prompts.
	trustBuild     func()
	trustBuildOnce sync.Once
}

// NewWithRing creates a Store backed by an existing keyring.Keyring implementation.
// Primarily useful for testing with in-memory or mock backends.
func NewWithRing(ring keyring.Keyring, serviceName string) *Store {
	if serviceName == "" {
		serviceName = "nokey"
	}
	s := &Store{ring: ring, serviceName: serviceName, cache: make(map[string]keyring.Item)}
	setBackoffStoreFn(s)
	return s
}

// New creates a new keyring store with the specified backend and service name.
// If backend is empty, the default backend for the platform is used.
// If useBiometrics is true, Touch ID is enabled for macOS keychain access.
// If dedicated is true AND keychainName is non-empty, the macOS backend uses
// a dedicated keychain file (~/Library/Keychains/<keychainName>.keychain-db)
// instead of the user's login keychain. Touch ID only actually works in this
// mode because byteness/keyring v1.9.0 silently ignores UseBiometrics for
// login-keychain access.
// dedicated and keychainName are ignored on non-macOS platforms.
func New(backend, serviceName string, useBiometrics bool, dedicated bool, keychainName string) (*Store, error) {
	if serviceName == "" {
		serviceName = "nokey"
	}

	// An empty backend selects the platform default.
	backendType := keyring.BackendType(backend)

	fileDir := getFileBackendDir()
	// Migrate any legacy file-backend entries from the parent config dir
	// (where they used to live) into the dedicated subdirectory. This runs
	// whatever the backend; it is a no-op on already-migrated installs and
	// on first runs.
	if oldDir := legacyFileBackendDir(); oldDir != "" && oldDir != fileDir {
		if err := migrateFileBackendDir(oldDir, fileDir); err != nil {
			return nil, fmt.Errorf("migrate legacy file-backend layout: %w", err)
		}
	}

	config := keyring.Config{
		ServiceName:              serviceName,
		AllowedBackends:          []keyring.BackendType{backendType},
		KeychainTrustApplication: true,
		FileDir:                  fileDir,
		FilePasswordFunc:         filePasswordPrompt,
		UseBiometrics:            useBiometrics,
		TouchIDAccount:           TouchIDAccount,
		TouchIDService:           serviceName,
	}

	// Dedicated keychain mode: setting KeychainName makes the library use
	// <name>.keychain-db. This is the only mode where the library actually
	// honours UseBiometrics — login-keychain access silently ignores it.
	if dedicated && keychainName != "" {
		config.KeychainName = keychainName
	}

	// If no specific backend, allow all backends
	if backend == "" {
		config.AllowedBackends = nil
	}

	ring, err := keyringOpenFn(config)
	if err != nil {
		return nil, fmt.Errorf("failed to open keyring: %w", err)
	}

	s := &Store{
		ring:        ring,
		serviceName: serviceName,
		cache:       make(map[string]keyring.Item),
	}
	if path := DedicatedKeychainPath(keychainName); dedicated && path != "" {
		s.trustBuild = func() {
			awaitHandover(path)
			keys, err := ring.Keys()
			if err == nil {
				_, err = trustRunningBuild(path, serviceName, keys)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "nokey: warning: could not let this build read the keychain without prompts: %v\n", err)
			}
			if _, err := handOverToDeveloperID(path, serviceName, ring.Keys); err != nil {
				fmt.Fprintf(os.Stderr, "nokey: warning: could not let releases signed with Developer ID read the keychain without prompts: %v\n", err)
			}
		}
	}
	setBackoffStoreFn(s)
	return s, nil
}

// reservedPrefix marks nokey's own keyring entries: the PIN hash, the
// failure counter, audit keys and migration flags.
const reservedPrefix = "__nokey_"

// errReserved is returned when a public method is given a reserved key.
var errReserved = fmt.Errorf("secret name cannot use reserved prefix '__nokey_'")

// Set stores a secret value for the given key. Reserved __nokey_ keys are
// refused: they hold the PIN hash and other state that a caller able to
// run nokey must not be able to replace. nokey's own code uses SetInternal.
func (s *Store) Set(key, value string) error {
	if err := ValidateSecretName(key); err != nil {
		return err
	}
	return s.set(key, value)
}

// SetInternal stores one of nokey's own __nokey_ entries.
func (s *Store) SetInternal(key, value string) error {
	if !strings.HasPrefix(key, reservedPrefix) {
		return fmt.Errorf("internal key %q must use the reserved prefix", key)
	}
	return s.set(key, value)
}

func (s *Store) set(key, value string) error {
	item := keyring.Item{
		Key:   key,
		Data:  []byte(value),
		Label: "nokey: " + key,
	}

	if err := s.ring.Set(item); err != nil {
		return fmt.Errorf("failed to store secret: %w", err)
	}

	s.mu.Lock()
	s.cache[key] = item
	s.mu.Unlock()
	return nil
}

// Get retrieves a secret value for the given key. Reserved __nokey_ keys
// are refused; nokey's own code uses GetInternal.
func (s *Store) Get(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("key cannot be empty")
	}
	if strings.HasPrefix(key, reservedPrefix) {
		return "", errReserved
	}
	return s.get(key)
}

// GetInternal retrieves one of nokey's own __nokey_ entries.
func (s *Store) GetInternal(key string) (string, error) {
	if !strings.HasPrefix(key, reservedPrefix) {
		return "", fmt.Errorf("internal key %q must use the reserved prefix", key)
	}
	return s.get(key)
}

func (s *Store) get(key string) (string, error) {
	s.mu.RLock()
	if item, ok := s.cache[key]; ok {
		s.mu.RUnlock()
		return string(item.Data), nil
	}
	s.mu.RUnlock()

	if s.trustBuild != nil {
		s.trustBuildOnce.Do(s.trustBuild)
	}
	item, err := s.ring.Get(key)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return "", fmt.Errorf("secret not found: %s", key)
		}
		return "", fmt.Errorf("failed to retrieve secret: %w", err)
	}

	s.mu.Lock()
	s.cache[key] = item
	s.mu.Unlock()
	return string(item.Data), nil
}

// Delete removes a secret for the given key. Reserved __nokey_ keys are
// refused, so the PIN can't be switched off by deleting its hash; nokey's
// own code uses DeleteInternal.
func (s *Store) Delete(key string) error {
	if key == "" {
		return fmt.Errorf("key cannot be empty")
	}
	if strings.HasPrefix(key, reservedPrefix) {
		return errReserved
	}
	return s.delete(key)
}

// DeleteInternal removes one of nokey's own __nokey_ entries.
func (s *Store) DeleteInternal(key string) error {
	if !strings.HasPrefix(key, reservedPrefix) {
		return fmt.Errorf("internal key %q must use the reserved prefix", key)
	}
	return s.delete(key)
}

func (s *Store) delete(key string) error {
	if err := s.ring.Remove(key); err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return fmt.Errorf("secret not found: %s", key)
		}
		return fmt.Errorf("failed to delete secret: %w", err)
	}

	s.mu.Lock()
	delete(s.cache, key)
	s.mu.Unlock()
	return nil
}

// Rename moves the secret stored under oldKey to newKey. The keyring has
// no native rename, so the value is copied to newKey, read back and
// compared, and only then is oldKey removed. If removing oldKey fails the
// copy is removed again, so a failed rename never leaves both names in
// place. Rename refuses to overwrite an existing newKey and never touches
// internal __nokey_ keys.
func (s *Store) Rename(oldKey, newKey string) error {
	if oldKey == "" {
		return fmt.Errorf("key cannot be empty")
	}
	if strings.HasPrefix(oldKey, reservedPrefix) {
		return errReserved
	}
	if err := ValidateSecretName(newKey); err != nil {
		return err
	}
	if oldKey == newKey {
		return fmt.Errorf("old and new names are the same: %s", oldKey)
	}

	// Check for the new name via Keys, not Get, so the check reads no
	// secret value (and triggers no access prompt for it).
	keys, err := s.ring.Keys()
	if err != nil {
		return fmt.Errorf("failed to list secrets: %w", err)
	}
	for _, k := range keys {
		if k == newKey {
			return fmt.Errorf("secret already exists: %s", newKey)
		}
	}

	if s.trustBuild != nil {
		s.trustBuildOnce.Do(s.trustBuild)
	}
	item, err := s.ring.Get(oldKey)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return fmt.Errorf("secret not found: %s", oldKey)
		}
		return fmt.Errorf("failed to retrieve secret: %w", err)
	}

	moved := keyring.Item{
		Key:   newKey,
		Data:  item.Data,
		Label: "nokey: " + newKey,
	}
	if err := s.ring.Set(moved); err != nil {
		return fmt.Errorf("failed to store secret: %w", err)
	}

	check, err := s.ring.Get(newKey)
	if err != nil || !bytes.Equal(check.Data, item.Data) {
		_ = s.ring.Remove(newKey)
		if err != nil {
			return fmt.Errorf("failed to verify renamed secret: %w", err)
		}
		return fmt.Errorf("failed to verify renamed secret: stored value does not match")
	}

	if err := s.ring.Remove(oldKey); err != nil {
		if rbErr := s.ring.Remove(newKey); rbErr != nil {
			return fmt.Errorf("failed to delete old secret %s: %w (the copy at %s could not be removed: %w)", oldKey, err, newKey, rbErr)
		}
		return fmt.Errorf("failed to delete old secret %s: %w", oldKey, err)
	}

	s.mu.Lock()
	delete(s.cache, oldKey)
	s.cache[newKey] = moved
	s.mu.Unlock()
	return nil
}

// List returns all stored secret keys (not values)
// Filters out internal keys like the PIN hash
func (s *Store) List() ([]string, error) {
	keys, err := s.ring.Keys()
	if err != nil {
		return nil, fmt.Errorf("failed to list secrets: %w", err)
	}

	// Filter out internal keys (PIN hash)
	filtered := make([]string, 0, len(keys))
	for _, key := range keys {
		if !strings.HasPrefix(key, "__nokey_") {
			filtered = append(filtered, key)
		}
	}

	// Sort keys for consistent output
	sort.Strings(filtered)

	return filtered, nil
}

// GetAll retrieves all secrets as a map of key-value pairs
func (s *Store) GetAll() (map[string]string, error) {
	keys, err := s.List()
	if err != nil {
		return nil, err
	}
	return s.GetMany(keys)
}

// GetMany retrieves only the given secrets, so callers that need a subset
// don't read (and trigger access prompts for) every stored value.
func (s *Store) GetMany(keys []string) (map[string]string, error) {
	secrets := make(map[string]string, len(keys))
	for _, key := range keys {
		value, err := s.Get(key)
		if err != nil {
			return nil, err
		}
		secrets[key] = value
	}

	return secrets, nil
}

// getFileBackendDir returns the directory for the encrypted file backend.
// We use a dedicated subdirectory under ConfigDir because the underlying
// keyring library treats every file in FileDir as a keyring entry — if
// the directory were shared with config.yaml/policies.yaml/audit.log
// those would be misread as secrets.
func getFileBackendDir() string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return homeDir + "/.config/nokey/keyring"
}

// legacyFileBackendDir returns the directory that earlier nokey releases
// used as the file-backend FileDir (the same as ConfigDir). Used only by
// the one-time migration; never as a runtime path.
func legacyFileBackendDir() string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return homeDir + "/.config/nokey"
}

// filePasswordPrompt is called when the file backend needs a password
func filePasswordPrompt(prompt string) (string, error) {
	fmt.Fprintf(os.Stderr, "File-based keyring requires a password.\n")
	fmt.Fprintf(os.Stderr, "%s: ", prompt)

	password, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr) // Newline after password input
	if err != nil {
		return "", err
	}

	return string(password), nil
}

// HasPIN reports whether a PIN is configured. It returns an error when the
// PIN hash can't be read for any reason other than its absence (a locked
// keychain, a denied prompt), so that callers deciding whether to ask for
// the PIN fail closed instead of treating the error as "no PIN".
func (s *Store) HasPIN() (bool, error) {
	_, err := s.GetInternal(auth.PINHashKey)
	if err == nil {
		return true, nil
	}
	if IsNotFound(err) {
		return false, nil
	}
	return false, fmt.Errorf("check whether a PIN is configured: %w", err)
}

// GetPINHash retrieves the stored PIN hash
func (s *Store) GetPINHash() (string, error) {
	val, err := s.GetInternal(auth.PINHashKey)
	if err != nil {
		if IsNotFound(err) {
			return "", fmt.Errorf("no PIN configured (run: nokey auth setup)")
		}
		return "", fmt.Errorf("failed to retrieve PIN hash: %w", err)
	}
	return val, nil
}

// SetPINHash stores the PIN hash
func (s *Store) SetPINHash(hash string) error {
	if err := s.SetInternal(auth.PINHashKey, hash); err != nil {
		return fmt.Errorf("failed to store PIN hash: %w", err)
	}
	return nil
}

// DeletePINHash removes the PIN hash (disables authentication)
func (s *Store) DeletePINHash() error {
	if err := s.DeleteInternal(auth.PINHashKey); err != nil {
		if IsNotFound(err) {
			return fmt.Errorf("no PIN configured")
		}
		return fmt.Errorf("failed to delete PIN: %w", err)
	}
	return nil
}

// keyringOpenFn is the function used to open a keyring backend. Overridable for testing.
var keyringOpenFn = keyring.Open

// authenticateFn is the function used to verify PIN auth. Overridable for testing.
var authenticateFn = auth.Authenticate

// setBackoffStoreFn registers a Store as the backing store for PIN failure
// backoff. Every constructor calls it, so the rate limiter is armed for any
// process that can reach a PIN hash. Overridable for testing.
var setBackoffStoreFn = func(s *Store) { auth.SetBackoffStore(s) }

// AuthenticatedGetAll retrieves all secrets after authenticating with PIN
// This provides zero-trust security: even if Claude runs this command,
// it cannot access secrets without a human entering the PIN
func (s *Store) AuthenticatedGetAll() (map[string]string, error) {
	if err := s.authenticate(); err != nil {
		return nil, err
	}

	// PIN verified, return secrets
	return s.GetAll()
}

// AuthenticatedGetMany is AuthenticatedGetAll restricted to the given keys.
func (s *Store) AuthenticatedGetMany(keys []string) (map[string]string, error) {
	if err := s.authenticate(); err != nil {
		return nil, err
	}

	// PIN verified, return the requested secrets
	return s.GetMany(keys)
}

// authenticate requires the human to enter the PIN before secrets are read.
func (s *Store) authenticate() error {
	// Get the stored PIN hash
	storedHash, err := s.GetPINHash()
	if err != nil {
		return err
	}

	// Require human to enter PIN
	if err := authenticateFn(storedHash); err != nil {
		return err
	}

	return nil
}

// AllKeys returns all stored keys, including internal __nokey_* keys.
// Unlike List(), this does not filter out internal keys.
func (s *Store) AllKeys() ([]string, error) {
	keys, err := s.ring.Keys()
	if err != nil {
		return nil, fmt.Errorf("failed to list keys: %w", err)
	}
	sort.Strings(keys)
	return keys, nil
}

// MigrateAllItems re-creates all keychain items so they pick up the current
// keyring.Config (notably KeychainTrustApplication). On non-macOS platforms
// this is a no-op.
func (s *Store) MigrateAllItems() (int, error) {
	if runtime.GOOS != "darwin" {
		return 0, nil
	}

	keys, err := s.ring.Keys()
	if err != nil {
		return 0, fmt.Errorf("failed to enumerate keys: %w", err)
	}

	// Read all values into memory first (safety: data preserved if crash mid-migration)
	type entry struct {
		key  string
		item keyring.Item
	}
	entries := make([]entry, 0, len(keys))
	for _, k := range keys {
		item, err := s.ring.Get(k)
		if err != nil {
			// Skip non-keyring files that live in the same directory
			// (e.g. audit.log, config.yaml, policies.yaml)
			fmt.Fprintf(os.Stderr, "Warning: skipping %q during migration: %v\n", k, err)
			continue
		}
		entries = append(entries, entry{key: k, item: item})
	}

	// Deep-copy Data so zeroing entries doesn't corrupt the backend's storage
	for i := range entries {
		entries[i].item.Data = bytes.Clone(entries[i].item.Data)
	}

	// Zero all loaded secret data on every exit path (including errors).
	defer func() {
		for i := range entries {
			sensitive.ClearBytes(entries[i].item.Data)
		}
	}()

	// Re-create each item to pick up new ACL. We remove first, then set —
	// removal is required because macOS Keychain does not update ACLs on
	// an in-place Set. If Set fails after Remove, we retry once before
	// giving up so that a transient error doesn't cause data loss (the
	// original value is still held in memory in `entries`).
	for _, e := range entries {
		if err := s.ring.Remove(e.key); err != nil {
			return 0, fmt.Errorf("failed to remove key %q during migration: %w", e.key, err)
		}
		if err := s.ring.Set(e.item); err != nil {
			// Retry once — the item was just removed, a transient failure
			// here would lose data if we don't try again.
			if retryErr := s.ring.Set(e.item); retryErr != nil {
				return 0, fmt.Errorf("failed to re-create key %q during migration (data may need manual recovery): retry: %w (original: %w)", e.key, retryErr, err)
			}
		}
		// Cache a deep copy — the deferred zeroing will zero entries' backing arrays
		cached := e.item
		cached.Data = bytes.Clone(e.item.Data)
		s.mu.Lock()
		s.cache[e.key] = cached
		s.mu.Unlock()
	}

	return len(entries), nil
}

// keychainMigratedKey is a sentinel written after MigrateAllItems succeeds.
const keychainMigratedKey = "__nokey_keychain_migrated__"

// IsKeychainMigrated returns true if the keychain migration sentinel exists.
func (s *Store) IsKeychainMigrated() bool {
	val, err := s.GetInternal(keychainMigratedKey)
	return err == nil && val == "1"
}

// SetKeychainMigrated writes the migration sentinel key.
func (s *Store) SetKeychainMigrated() error {
	return s.SetInternal(keychainMigratedKey, "1")
}

// migratedToDedicatedKey marks a Store as the post-migration *destination*
// in the v0.5.0 login → dedicated keychain move. Living on the destination
// (not the source) lets `from-dedicated` know there is something to roll
// back without re-opening the login keychain just to find out.
const migratedToDedicatedKey = "__nokey_migrated_to_dedicated__"

// IsMigratedToDedicated returns true if the v0.5.0 dedicated-keychain
// migration sentinel is present on this store.
func (s *Store) IsMigratedToDedicated() bool {
	val, err := s.GetInternal(migratedToDedicatedKey)
	return err == nil && val == "1"
}

// SetMigratedToDedicated writes the v0.5.0 dedicated-keychain migration
// sentinel. Callers should only invoke this after every secret has been
// copied AND verified — the sentinel is what tells future runs that the
// move is complete.
func (s *Store) SetMigratedToDedicated() error {
	return s.SetInternal(migratedToDedicatedKey, "1")
}

// DeleteMigratedToDedicated clears the v0.5.0 dedicated-keychain
// migration sentinel. Used by `from-dedicated` rollback. Returns nil
// if the sentinel is already absent so the rollback is idempotent.
func (s *Store) DeleteMigratedToDedicated() error {
	if err := s.DeleteInternal(migratedToDedicatedKey); err != nil {
		if IsNotFound(err) {
			return nil
		}
		return err
	}
	return nil
}

// DedicatedKeychainPath returns the absolute path nokey uses for a
// dedicated macOS keychain file: ~/Library/Keychains/<name>.keychain-db.
// Returns "" on non-darwin platforms or when the home directory cannot
// be resolved. name is taken as-is — callers are responsible for passing
// a non-empty value (the cmd layer defaults this to "nokey").
func DedicatedKeychainPath(name string) string {
	if runtime.GOOS != "darwin" || name == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home + "/Library/Keychains/" + name + ".keychain-db"
}

// IsNotFound returns true if the error indicates a key was not found in the keyring
func IsNotFound(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "secret not found:")
}
