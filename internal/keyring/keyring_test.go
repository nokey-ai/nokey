package keyring

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/byteness/keyring"
	"github.com/nokey-ai/nokey/internal/auth"
)

// mockRing is an in-memory keyring.Keyring for testing. The mutex makes
// it safe to use from concurrent tests; Store has its own cache mutex.
type mockRing struct {
	mu    sync.Mutex
	items map[string]keyring.Item
}

func newMockRing() *mockRing {
	return &mockRing{items: make(map[string]keyring.Item)}
}

func (m *mockRing) Get(key string) (keyring.Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[key]
	if !ok {
		return keyring.Item{}, keyring.ErrKeyNotFound
	}
	return item, nil
}

func (m *mockRing) GetMetadata(_ string) (keyring.Metadata, error) {
	return keyring.Metadata{}, keyring.ErrMetadataNotSupported
}

func (m *mockRing) Set(item keyring.Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[item.Key] = item
	return nil
}

func (m *mockRing) Remove(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[key]; !ok {
		return keyring.ErrKeyNotFound
	}
	delete(m.items, key)
	return nil
}

func (m *mockRing) Keys() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.items))
	for k := range m.items {
		keys = append(keys, k)
	}
	return keys, nil
}

func newTestStore() *Store {
	return NewWithRing(newMockRing(), "test")
}

func TestStore_SetGet(t *testing.T) {
	s := newTestStore()
	if err := s.Set("MY_KEY", "myvalue"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	val, err := s.Get("MY_KEY")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if val != "myvalue" {
		t.Errorf("Get = %q, want %q", val, "myvalue")
	}
}

func TestStore_TrustBuildRunsOnceBeforeFirstRead(t *testing.T) {
	s := newTestStore()
	for _, k := range []string{"A", "B"} {
		if err := s.ring.Set(keyring.Item{Key: k, Data: []byte("v")}); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	s.trustBuild = func() { calls++ }

	if _, err := s.List(); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("trustBuild ran on List, which reads no secret values")
	}
	for _, k := range []string{"A", "B", "A"} {
		if _, err := s.Get(k); err != nil {
			t.Fatalf("Get %s: %v", k, err)
		}
	}
	if calls != 1 {
		t.Errorf("trustBuild ran %d times, want once", calls)
	}
}

func TestStore_Get_NotFound(t *testing.T) {
	s := newTestStore()
	_, err := s.Get("NONEXISTENT")
	if err == nil {
		t.Fatal("expected error for missing key")
	}
	if !IsNotFound(err) {
		t.Errorf("IsNotFound should be true, got error: %v", err)
	}
}

func TestStore_EmptyKey(t *testing.T) {
	s := newTestStore()
	if err := s.Set("", "v"); err == nil {
		t.Error("Set with empty key should return error")
	}
	if _, err := s.Get(""); err == nil {
		t.Error("Get with empty key should return error")
	}
	if err := s.Delete(""); err == nil {
		t.Error("Delete with empty key should return error")
	}
}

func TestStore_Delete(t *testing.T) {
	s := newTestStore()
	if err := s.Set("K", "v"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Delete("K"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get("K"); err == nil {
		t.Error("Get after Delete should return error")
	}
}

func TestStore_Delete_NotFound(t *testing.T) {
	s := newTestStore()
	if err := s.Delete("MISSING"); err == nil {
		t.Error("Delete of missing key should return error")
	}
}

func TestStore_List_FiltersInternal(t *testing.T) {
	s := newTestStore()
	_ = s.Set("API_KEY", "v1")
	_ = s.Set("DB_PASS", "v2")
	_ = s.SetInternal("__nokey_internal", "hidden")

	keys, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 2 {
		t.Errorf("List returned %d keys, want 2: %v", len(keys), keys)
	}
	for _, k := range keys {
		if k == "__nokey_internal" {
			t.Error("List should filter out __nokey_-prefixed keys")
		}
	}
	// Should be sorted.
	if len(keys) == 2 && keys[0] > keys[1] {
		t.Errorf("List should return sorted keys, got %v", keys)
	}
}

func TestStore_GetAll(t *testing.T) {
	s := newTestStore()
	_ = s.Set("FOO", "bar")
	_ = s.Set("BAZ", "qux")

	all, err := s.GetAll()
	if err != nil {
		t.Fatalf("GetAll: %v", err)
	}
	if len(all) != 2 {
		t.Errorf("GetAll returned %d items, want 2", len(all))
	}
	if all["FOO"] != "bar" || all["BAZ"] != "qux" {
		t.Errorf("GetAll returned unexpected values: %v", all)
	}
}

func TestStore_PIN_Lifecycle(t *testing.T) {
	s := newTestStore()

	if has, err := s.HasPIN(); err != nil || has {
		t.Errorf("HasPIN initially = %v, %v; want false, nil", has, err)
	}

	if err := s.SetPINHash("hashvalue"); err != nil {
		t.Fatalf("SetPINHash: %v", err)
	}
	if has, err := s.HasPIN(); err != nil || !has {
		t.Errorf("HasPIN after SetPINHash = %v, %v; want true, nil", has, err)
	}

	hash, err := s.GetPINHash()
	if err != nil {
		t.Fatalf("GetPINHash: %v", err)
	}
	if hash != "hashvalue" {
		t.Errorf("GetPINHash = %q, want %q", hash, "hashvalue")
	}

	if err := s.DeletePINHash(); err != nil {
		t.Fatalf("DeletePINHash: %v", err)
	}
	if has, err := s.HasPIN(); err != nil || has {
		t.Errorf("HasPIN after DeletePINHash = %v, %v; want false, nil", has, err)
	}
}

func TestStore_GetPINHash_NotSet(t *testing.T) {
	s := newTestStore()
	if _, err := s.GetPINHash(); err == nil {
		t.Error("GetPINHash should error when no PIN is set")
	}
}

func TestStore_DeletePINHash_NotSet(t *testing.T) {
	s := newTestStore()
	if err := s.DeletePINHash(); err == nil {
		t.Error("DeletePINHash should error when no PIN is set")
	}
}

// --- getFileBackendDir ---

func TestGetFileBackendDir(t *testing.T) {
	dir := getFileBackendDir()
	if dir == "" {
		t.Error("getFileBackendDir should return a non-empty path")
	}
	if !strings.Contains(dir, ".config/nokey") {
		t.Errorf("getFileBackendDir = %q, should contain .config/nokey", dir)
	}
}

// --- NewWithRing ---

func TestNewWithRing_DefaultServiceName(t *testing.T) {
	s := NewWithRing(newMockRing(), "")
	if s.serviceName != "nokey" {
		t.Errorf("serviceName = %q, want %q", s.serviceName, "nokey")
	}
}

func TestNewWithRing_CustomServiceName(t *testing.T) {
	s := NewWithRing(newMockRing(), "custom")
	if s.serviceName != "custom" {
		t.Errorf("serviceName = %q, want %q", s.serviceName, "custom")
	}
}

// --- AuthenticatedGetAll ---

func TestAuthenticatedGetAll_Success(t *testing.T) {
	s := newTestStore()
	_ = s.Set("KEY1", "val1")
	_ = s.Set("KEY2", "val2")
	_ = s.SetPINHash("somehash")

	oldAuth := authenticateFn
	defer func() { authenticateFn = oldAuth }()
	authenticateFn = func(hash string) error { return nil }

	secrets, err := s.AuthenticatedGetAll()
	if err != nil {
		t.Fatalf("AuthenticatedGetAll: %v", err)
	}
	if len(secrets) != 2 {
		t.Errorf("expected 2 secrets, got %d", len(secrets))
	}
	if secrets["KEY1"] != "val1" {
		t.Errorf("KEY1 = %q, want %q", secrets["KEY1"], "val1")
	}
}

func TestAuthenticatedGetAll_AuthFails(t *testing.T) {
	s := newTestStore()
	_ = s.SetPINHash("somehash")

	oldAuth := authenticateFn
	defer func() { authenticateFn = oldAuth }()
	authenticateFn = func(hash string) error { return fmt.Errorf("auth failed") }

	_, err := s.AuthenticatedGetAll()
	if err == nil {
		t.Error("AuthenticatedGetAll should fail when auth fails")
	}
}

func TestAuthenticatedGetAll_NoPIN(t *testing.T) {
	s := newTestStore()

	_, err := s.AuthenticatedGetAll()
	if err == nil {
		t.Error("AuthenticatedGetAll should fail when no PIN configured")
	}
}

// --- Store edge cases ---

func TestStore_SetOverwrite(t *testing.T) {
	s := newTestStore()
	_ = s.Set("KEY", "v1")
	_ = s.Set("KEY", "v2")

	val, err := s.Get("KEY")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if val != "v2" {
		t.Errorf("Get = %q, want %q", val, "v2")
	}
}

func TestStore_List_Empty(t *testing.T) {
	s := newTestStore()
	keys, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("List on empty store should return 0 keys, got %d", len(keys))
	}
}

func TestStore_GetAll_Empty(t *testing.T) {
	s := newTestStore()
	all, err := s.GetAll()
	if err != nil {
		t.Fatalf("GetAll: %v", err)
	}
	if len(all) != 0 {
		t.Errorf("GetAll on empty store should return 0 items, got %d", len(all))
	}
}

func TestIsNotFound(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("secret not found: KEY"), true},
		{errors.New("secret not found:"), true},
		{errors.New("other error"), false},
		{errors.New("failed to retrieve: something"), false},
	}
	for _, tt := range tests {
		if got := IsNotFound(tt.err); got != tt.want {
			t.Errorf("IsNotFound(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

// --- Error-returning mock ---

// errorRing is a mock keyring that returns errors on demand.
type errorRing struct {
	mockRing
	setErr    error
	getErr    error
	removeErr error
	keysErr   error
}

func (m *errorRing) Set(item keyring.Item) error {
	if m.setErr != nil {
		return m.setErr
	}
	return m.mockRing.Set(item)
}

func (m *errorRing) Get(key string) (keyring.Item, error) {
	if m.getErr != nil {
		return keyring.Item{}, m.getErr
	}
	return m.mockRing.Get(key)
}

func (m *errorRing) Remove(key string) error {
	if m.removeErr != nil {
		return m.removeErr
	}
	return m.mockRing.Remove(key)
}

func (m *errorRing) Keys() ([]string, error) {
	if m.keysErr != nil {
		return nil, m.keysErr
	}
	return m.mockRing.Keys()
}

// selectiveErrorRing is a mock keyring that returns errors for specific keys.
type selectiveErrorRing struct {
	mockRing
	getErrKeys map[string]error
}

func (m *selectiveErrorRing) Get(key string) (keyring.Item, error) {
	if err, ok := m.getErrKeys[key]; ok {
		return keyring.Item{}, err
	}
	return m.mockRing.Get(key)
}

// --- Ring error tests ---

func TestStore_Set_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), setErr: errors.New("ring write failed")}
	s := NewWithRing(ring, "test")
	err := s.Set("KEY", "val")
	if err == nil {
		t.Error("expected error from ring")
	}
	if !strings.Contains(err.Error(), "failed to store") {
		t.Errorf("error = %v, want 'failed to store' prefix", err)
	}
}

func TestStore_Get_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), getErr: errors.New("ring read failed")}
	s := NewWithRing(ring, "test")
	_, err := s.Get("KEY")
	if err == nil {
		t.Error("expected error from ring")
	}
	if !strings.Contains(err.Error(), "failed to retrieve") {
		t.Errorf("error = %v, want 'failed to retrieve' prefix", err)
	}
}

func TestStore_Delete_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), removeErr: errors.New("ring remove failed")}
	s := NewWithRing(ring, "test")
	// Set first so it exists
	ring.removeErr = nil
	_ = s.Set("KEY", "val")
	ring.removeErr = errors.New("ring remove failed")
	err := s.Delete("KEY")
	if err == nil {
		t.Error("expected error from ring")
	}
	if !strings.Contains(err.Error(), "failed to delete") {
		t.Errorf("error = %v, want 'failed to delete' prefix", err)
	}
}

func TestStore_List_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), keysErr: errors.New("ring keys failed")}
	s := NewWithRing(ring, "test")
	_, err := s.List()
	if err == nil {
		t.Error("expected error from ring")
	}
	if !strings.Contains(err.Error(), "failed to list") {
		t.Errorf("error = %v, want 'failed to list' prefix", err)
	}
}

func TestStore_GetAll_ListError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), keysErr: errors.New("ring keys failed")}
	s := NewWithRing(ring, "test")
	_, err := s.GetAll()
	if err == nil {
		t.Error("expected error when GetAll fails")
	}
}

func TestStore_GetPINHash_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), getErr: errors.New("ring failed")}
	s := NewWithRing(ring, "test")
	_, err := s.GetPINHash()
	if err == nil {
		t.Error("expected error")
	}
	if !strings.Contains(err.Error(), "failed to retrieve PIN") {
		t.Errorf("error = %v, want 'failed to retrieve PIN' prefix", err)
	}
}

func TestStore_SetPINHash_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), setErr: errors.New("ring failed")}
	s := NewWithRing(ring, "test")
	err := s.SetPINHash("hash")
	if err == nil {
		t.Error("expected error")
	}
	if !strings.Contains(err.Error(), "failed to store PIN") {
		t.Errorf("error = %v, want 'failed to store PIN' prefix", err)
	}
}

func TestStore_DeletePINHash_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), removeErr: errors.New("ring failed")}
	s := NewWithRing(ring, "test")
	// First set the PIN hash successfully
	ring.removeErr = nil
	_ = s.SetPINHash("hash")
	ring.removeErr = errors.New("ring failed")
	err := s.DeletePINHash()
	if err == nil {
		t.Error("expected error")
	}
	if !strings.Contains(err.Error(), "failed to delete PIN") {
		t.Errorf("error = %v, want 'failed to delete PIN' prefix", err)
	}
}

func TestStore_HasPIN_RingError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), getErr: errors.New("ring failed")}
	s := NewWithRing(ring, "test")
	if _, err := s.HasPIN(); err == nil {
		t.Error("HasPIN should return an error when the ring errors, so callers fail closed")
	}
}

func TestStore_GetAll_GetError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")

	// Insert a key directly into the ring (bypassing cache)
	ring.items["MYKEY"] = keyring.Item{Key: "MYKEY", Data: []byte("val")}

	// Make Get fail — the key exists in ring.Keys() but ring.Get() errors
	ring.getErr = errors.New("ring get failed")

	_, err := s.GetAll()
	if err == nil {
		t.Error("expected error when individual Get fails in GetAll")
	}
}

// --- backoff store registration ---

// captureBackoffRegistration intercepts the auth.SetBackoffStore call so tests
// can assert the wiring without mutating global auth state.
func captureBackoffRegistration(t *testing.T) *[]*Store {
	t.Helper()
	old := setBackoffStoreFn
	t.Cleanup(func() { setBackoffStoreFn = old })

	var registered []*Store
	setBackoffStoreFn = func(s *Store) { registered = append(registered, s) }
	return &registered
}

func TestNewWithRing_RegistersBackoffStore(t *testing.T) {
	registered := captureBackoffRegistration(t)

	s := NewWithRing(newMockRing(), "nokey")

	if len(*registered) != 1 || (*registered)[0] != s {
		t.Fatalf("NewWithRing should register the returned store for PIN backoff, got %v", *registered)
	}
}

func TestNew_RegistersBackoffStore(t *testing.T) {
	registered := captureBackoffRegistration(t)

	oldOpen := keyringOpenFn
	defer func() { keyringOpenFn = oldOpen }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		return newMockRing(), nil
	}

	s, err := New("", "nokey", false, false, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if len(*registered) != 1 || (*registered)[0] != s {
		t.Fatalf("New should register the returned store for PIN backoff, got %v", *registered)
	}
}

// --- New() tests via injectable keyringOpenFn ---

func TestNew_DefaultBackend(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if config.AllowedBackends != nil {
			t.Errorf("AllowedBackends should be nil for default backend, got %v", config.AllowedBackends)
		}
		return newMockRing(), nil
	}

	s, err := New("", "myservice", false, false, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.serviceName != "myservice" {
		t.Errorf("serviceName = %q, want %q", s.serviceName, "myservice")
	}
}

func TestNew_SpecificBackend(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if len(config.AllowedBackends) != 1 || config.AllowedBackends[0] != "file" {
			t.Errorf("AllowedBackends = %v, want [file]", config.AllowedBackends)
		}
		return newMockRing(), nil
	}

	s, err := New("file", "", false, false, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.serviceName != "nokey" {
		t.Errorf("serviceName = %q, want default %q", s.serviceName, "nokey")
	}
}

func TestNew_OpenError(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		return nil, fmt.Errorf("keyring unavailable")
	}

	_, err := New("", "test", false, false, "")
	if err == nil {
		t.Fatal("New should fail when keyring.Open fails")
	}
	if !strings.Contains(err.Error(), "failed to open keyring") {
		t.Errorf("error = %v, want 'failed to open keyring'", err)
	}
}

func TestNew_DefaultServiceName(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if config.ServiceName != "nokey" {
			t.Errorf("ServiceName = %q, want %q", config.ServiceName, "nokey")
		}
		return newMockRing(), nil
	}

	s, err := New("", "", false, false, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.serviceName != "nokey" {
		t.Errorf("serviceName = %q, want %q", s.serviceName, "nokey")
	}
}

func TestAuthenticatedGetAll_GetAllError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")

	// Set up PIN hash successfully
	_ = s.SetPINHash("somehash")

	oldAuth := authenticateFn
	defer func() { authenticateFn = oldAuth }()
	authenticateFn = func(hash string) error { return nil }

	// Now make Keys fail
	ring.keysErr = errors.New("keys failed")
	_, err := s.AuthenticatedGetAll()
	if err == nil {
		t.Error("expected error when GetAll fails")
	}
}

// --- Cache behavior tests ---

func TestStore_Cache_GetServedFromCache(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")

	// Set populates cache
	_ = s.Set("KEY", "val")

	// Make ring.Get fail — should still return from cache
	ring.getErr = errors.New("ring broken")
	val, err := s.Get("KEY")
	if err != nil {
		t.Fatalf("Get should serve from cache: %v", err)
	}
	if val != "val" {
		t.Errorf("Get = %q, want %q", val, "val")
	}
}

func TestStore_Cache_DeleteEvictsCache(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")

	_ = s.Set("KEY", "val")
	_ = s.Delete("KEY")

	// After delete, cache should be evicted; ring.Get returns not found
	_, err := s.Get("KEY")
	if err == nil {
		t.Error("Get after Delete should fail")
	}
}

func TestStore_Cache_SetOverwritesCache(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")

	_ = s.Set("KEY", "v1")
	_ = s.Set("KEY", "v2")

	// Make ring fail to prove we're reading from cache
	ring.getErr = errors.New("ring broken")
	val, err := s.Get("KEY")
	if err != nil {
		t.Fatalf("Get should serve from cache: %v", err)
	}
	if val != "v2" {
		t.Errorf("Get = %q, want %q", val, "v2")
	}
}

func TestStore_Cache_GetPopulatesCache(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")

	// Insert directly into ring, bypassing cache
	ring.items["KEY"] = keyring.Item{Key: "KEY", Data: []byte("val")}

	// First Get populates cache
	_, err := s.Get("KEY")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Now break ring — second Get should still work from cache
	ring.getErr = errors.New("ring broken")
	val, err := s.Get("KEY")
	if err != nil {
		t.Fatalf("cached Get: %v", err)
	}
	if val != "val" {
		t.Errorf("Get = %q, want %q", val, "val")
	}
}

// --- AllKeys tests ---

func TestStore_AllKeys_IncludesInternal(t *testing.T) {
	s := newTestStore()
	_ = s.Set("API_KEY", "v1")
	_ = s.SetInternal("__nokey_internal", "hidden")

	keys, err := s.AllKeys()
	if err != nil {
		t.Fatalf("AllKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Errorf("AllKeys returned %d keys, want 2: %v", len(keys), keys)
	}
	found := false
	for _, k := range keys {
		if k == "__nokey_internal" {
			found = true
		}
	}
	if !found {
		t.Error("AllKeys should include __nokey_-prefixed keys")
	}
}

func TestStore_AllKeys_Sorted(t *testing.T) {
	s := newTestStore()
	_ = s.Set("Z_KEY", "v")
	_ = s.Set("A_KEY", "v")
	_ = s.Set("M_KEY", "v")

	keys, err := s.AllKeys()
	if err != nil {
		t.Fatalf("AllKeys: %v", err)
	}
	for i := 1; i < len(keys); i++ {
		if keys[i-1] > keys[i] {
			t.Errorf("AllKeys not sorted: %v", keys)
			break
		}
	}
}

func TestStore_AllKeys_Error(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing(), keysErr: errors.New("keys failed")}
	s := NewWithRing(ring, "test")
	_, err := s.AllKeys()
	if err == nil {
		t.Error("AllKeys should return error when ring.Keys fails")
	}
}

// --- MigrateAllItems tests ---

func TestStore_MigrateAllItems_Migrate(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MigrateAllItems is macOS-only")
	}
	s := newTestStore()
	_ = s.Set("KEY1", "v1")
	_ = s.SetInternal("__nokey_pin", "pinhash")

	count, err := s.MigrateAllItems()
	if err != nil {
		t.Fatalf("MigrateAllItems: %v", err)
	}
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}

	// Verify data preserved
	v1, _ := s.Get("KEY1")
	if v1 != "v1" {
		t.Errorf("KEY1 = %q after migrate, want %q", v1, "v1")
	}
	v2, _ := s.GetInternal("__nokey_pin")
	if v2 != "pinhash" {
		t.Errorf("__nokey_pin = %q after migrate, want %q", v2, "pinhash")
	}
}

func TestStore_MigrateAllItems_Empty(t *testing.T) {
	s := newTestStore()
	count, err := s.MigrateAllItems()
	if err != nil {
		t.Fatalf("MigrateAllItems: %v", err)
	}
	if count != 0 {
		t.Errorf("count = %d, want 0", count)
	}
}

func TestStore_MigrateAllItems_KeysError(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MigrateAllItems is macOS-only")
	}
	ring := &errorRing{mockRing: *newMockRing(), keysErr: errors.New("keys failed")}
	s := NewWithRing(ring, "test")
	_, err := s.MigrateAllItems()
	if err == nil {
		t.Error("MigrateAllItems should fail when Keys() errors")
	}
}

func TestStore_MigrateAllItems_GetError_SkipsUnreadable(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MigrateAllItems is macOS-only")
	}
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")
	// Insert directly to bypass cache
	ring.items["KEY"] = keyring.Item{Key: "KEY", Data: []byte("val")}
	ring.getErr = errors.New("get failed")

	count, err := s.MigrateAllItems()
	if err != nil {
		t.Fatalf("MigrateAllItems should skip unreadable keys, got error: %v", err)
	}
	if count != 0 {
		t.Errorf("count = %d, want 0 (all keys unreadable)", count)
	}
}

func TestStore_MigrateAllItems_PartialGetError(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MigrateAllItems is macOS-only")
	}
	ring := &selectiveErrorRing{
		mockRing:   *newMockRing(),
		getErrKeys: map[string]error{"bad_key": errors.New("illegal base64 data")},
	}
	s := NewWithRing(ring, "test")
	_ = s.Set("GOOD_KEY", "val1")
	// Insert a key that will fail on Get
	ring.items["bad_key"] = keyring.Item{Key: "bad_key", Data: []byte("corrupt")}

	count, err := s.MigrateAllItems()
	if err != nil {
		t.Fatalf("MigrateAllItems should skip bad keys: %v", err)
	}
	if count != 1 {
		t.Errorf("count = %d, want 1 (one good key migrated)", count)
	}
	v, err := s.Get("GOOD_KEY")
	if err != nil {
		t.Fatalf("Get GOOD_KEY after migration: %v", err)
	}
	if v != "val1" {
		t.Errorf("GOOD_KEY = %q, want %q", v, "val1")
	}
}

func TestStore_MigrateAllItems_RemoveError(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MigrateAllItems is macOS-only")
	}
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")
	_ = s.Set("KEY", "val")
	ring.removeErr = errors.New("remove failed")

	_, err := s.MigrateAllItems()
	if err == nil {
		t.Error("MigrateAllItems should fail when Remove() errors")
	}
}

func TestStore_MigrateAllItems_SetError(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MigrateAllItems is macOS-only")
	}
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")
	_ = s.Set("KEY", "val")
	// Remove will succeed (items exist), but Set will fail
	ring.setErr = errors.New("set failed")

	_, err := s.MigrateAllItems()
	if err == nil {
		t.Error("MigrateAllItems should fail when Set() errors")
	}
}

// --- ValidateSecretName ---

func TestValidateSecretName_Valid(t *testing.T) {
	valid := []string{"API_KEY", "my-secret", "a", "A1_B2.c3-d4", "UPPER_CASE_123"}
	for _, name := range valid {
		if err := ValidateSecretName(name); err != nil {
			t.Errorf("ValidateSecretName(%q) = %v, want nil", name, err)
		}
	}
}

func TestValidateSecretName_Invalid(t *testing.T) {
	cases := []struct {
		name string
		desc string
	}{
		{"", "empty"},
		{strings.Repeat("a", 129), "too long"},
		{"__nokey_internal", "reserved prefix"},
		{".dotfirst", "starts with dot"},
		{"-dashfirst", "starts with dash"},
		{"has space", "contains space"},
		{"has/slash", "contains slash"},
		{"has@at", "contains at sign"},
	}
	for _, tc := range cases {
		if err := ValidateSecretName(tc.name); err == nil {
			t.Errorf("ValidateSecretName(%q) [%s] = nil, want error", tc.name, tc.desc)
		}
	}
}

func TestStore_Set_RejectsInvalidName(t *testing.T) {
	s := newTestStore()
	if err := s.Set("has space", "val"); err == nil {
		t.Error("Set should reject invalid secret name")
	}
}

func TestStore_ReservedKeys(t *testing.T) {
	s := newTestStore()
	if err := s.SetInternal(auth.PINHashKey, "hash"); err != nil {
		t.Fatalf("SetInternal: %v", err)
	}

	// The public methods refuse reserved keys, so `nokey set`, `delete` and
	// `import` can't replace or remove the PIN hash.
	if err := s.Set(auth.PINHashKey, "planted"); err == nil {
		t.Error("Set accepted a reserved key")
	}
	if err := s.Delete(auth.PINHashKey); err == nil {
		t.Error("Delete accepted a reserved key")
	}
	if _, err := s.Get(auth.PINHashKey); err == nil {
		t.Error("Get accepted a reserved key")
	}
	if got, err := s.GetInternal(auth.PINHashKey); err != nil || got != "hash" {
		t.Errorf("GetInternal = %q, %v; want the original hash", got, err)
	}

	// The internal methods refuse ordinary secret names.
	if err := s.SetInternal("API_KEY", "v"); err == nil {
		t.Error("SetInternal accepted a non-reserved key")
	}
	if _, err := s.GetInternal("API_KEY"); err == nil {
		t.Error("GetInternal accepted a non-reserved key")
	}
	if err := s.DeleteInternal("API_KEY"); err == nil {
		t.Error("DeleteInternal accepted a non-reserved key")
	}
	if err := s.DeleteInternal(auth.PINHashKey); err != nil {
		t.Errorf("DeleteInternal: %v", err)
	}
}

func TestStore_Set_AllowsDotsAndDashes(t *testing.T) {
	s := newTestStore()
	if err := s.Set("my.secret-key", "val"); err != nil {
		t.Fatalf("Set should allow dots and dashes: %v", err)
	}
	v, err := s.Get("my.secret-key")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if v != "val" {
		t.Errorf("Get = %q, want %q", v, "val")
	}
}

// --- Trust flag test ---

func TestNew_KeychainTrustEnabled(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if !config.KeychainTrustApplication {
			t.Error("KeychainTrustApplication should be true")
		}
		return newMockRing(), nil
	}

	_, err := New("", "test", false, false, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
}

// --- Dedicated keychain tests ---

func TestNew_DedicatedKeychain_SetsKeychainName(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if config.KeychainName != "nokey" {
			t.Errorf("KeychainName = %q, want %q", config.KeychainName, "nokey")
		}
		return newMockRing(), nil
	}

	if _, err := New("", "test", false, true, "nokey"); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNew_DedicatedFalse_NoKeychainName(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if config.KeychainName != "" {
			t.Errorf("KeychainName = %q, want empty when dedicated=false", config.KeychainName)
		}
		return newMockRing(), nil
	}

	// Even with a non-empty name, dedicated=false must not set KeychainName.
	if _, err := New("", "test", false, false, "nokey"); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNew_DedicatedTrue_EmptyName_NoKeychainName(t *testing.T) {
	old := keyringOpenFn
	defer func() { keyringOpenFn = old }()
	keyringOpenFn = func(config keyring.Config) (keyring.Keyring, error) {
		if config.KeychainName != "" {
			t.Errorf("KeychainName = %q, want empty when name is empty", config.KeychainName)
		}
		return newMockRing(), nil
	}

	if _, err := New("", "test", false, true, ""); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// TestStore_Cache_ConcurrentAccess exercises Set/Get/Delete from many
// goroutines so the race detector can flag any unsynchronized access to
// Store.cache. Failure mode without the mutex: -race reports a data race
// on the cache map.
func TestStore_Cache_ConcurrentAccess(t *testing.T) {
	s := newTestStore()
	const workers = 16
	const ops = 200

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			defer wg.Done()
			for i := 0; i < ops; i++ {
				key := fmt.Sprintf("KEY_%d_%d", w, i%4)
				if err := s.Set(key, fmt.Sprintf("v%d", i)); err != nil {
					t.Errorf("Set: %v", err)
					return
				}
				if _, err := s.Get(key); err != nil {
					t.Errorf("Get: %v", err)
					return
				}
				if i%3 == 0 {
					_ = s.Delete(key)
				}
			}
		}(w)
	}
	wg.Wait()
}

// --- v0.5.0 dedicated-keychain helpers ---

func TestMigratedToDedicated_Lifecycle(t *testing.T) {
	s := newTestStore()
	if s.IsMigratedToDedicated() {
		t.Fatal("expected sentinel absent on fresh store")
	}
	if err := s.SetMigratedToDedicated(); err != nil {
		t.Fatalf("SetMigratedToDedicated: %v", err)
	}
	if !s.IsMigratedToDedicated() {
		t.Error("expected sentinel present after Set")
	}
	if err := s.DeleteMigratedToDedicated(); err != nil {
		t.Fatalf("DeleteMigratedToDedicated: %v", err)
	}
	if s.IsMigratedToDedicated() {
		t.Error("expected sentinel absent after Delete")
	}
	// Delete on absent sentinel must be idempotent so rollback can be re-run.
	if err := s.DeleteMigratedToDedicated(); err != nil {
		t.Errorf("DeleteMigratedToDedicated (absent) returned: %v", err)
	}
}

func TestDedicatedKeychainPath(t *testing.T) {
	if got := DedicatedKeychainPath(""); got != "" {
		t.Errorf("empty name should yield empty path, got %q", got)
	}

	got := DedicatedKeychainPath("nokey")
	if runtime.GOOS == "darwin" {
		if !strings.HasSuffix(got, "/Library/Keychains/nokey.keychain-db") {
			t.Errorf("darwin path: got %q", got)
		}
	} else if got != "" {
		t.Errorf("non-darwin path should be empty, got %q", got)
	}
}

// TestStore_WrappedNotFound checks a backend that wraps ErrKeyNotFound is
// still reported as a missing secret, which IsNotFound callers rely on.
func TestStore_WrappedNotFound(t *testing.T) {
	wrapped := fmt.Errorf("backend: %w", keyring.ErrKeyNotFound)
	ring := &errorRing{mockRing: *newMockRing(), getErr: wrapped, removeErr: wrapped}
	s := NewWithRing(ring, "test")

	if _, err := s.Get("KEY"); !IsNotFound(err) {
		t.Errorf("Get error = %v, want a not-found error", err)
	}
	if err := s.Delete("KEY"); !IsNotFound(err) {
		t.Errorf("Delete error = %v, want a not-found error", err)
	}
}

// countingRing records which keys were read from the backend.
type countingRing struct {
	*mockRing
	reads []string
}

func (c *countingRing) Get(key string) (keyring.Item, error) {
	c.reads = append(c.reads, key)
	return c.mockRing.Get(key)
}

func newCountingStore(t *testing.T, keys ...string) (*Store, *countingRing) {
	t.Helper()
	ring := &countingRing{mockRing: newMockRing()}
	for _, k := range keys {
		ring.items[k] = keyring.Item{Key: k, Data: []byte("v-" + k)}
	}
	return NewWithRing(ring, "test"), ring
}

func TestStore_GetMany_ReadsOnlyRequested(t *testing.T) {
	s, ring := newCountingStore(t, "A", "B", "C")

	got, err := s.GetMany([]string{"A", "C"})
	if err != nil {
		t.Fatalf("GetMany: %v", err)
	}
	if len(got) != 2 || got["A"] != "v-A" || got["C"] != "v-C" {
		t.Errorf("GetMany = %v", got)
	}
	if strings.Join(ring.reads, ",") != "A,C" {
		t.Errorf("backend reads = %v, want [A C]", ring.reads)
	}
}

func TestStore_GetMany_Missing(t *testing.T) {
	s, _ := newCountingStore(t, "A")
	if _, err := s.GetMany([]string{"A", "NOPE"}); err == nil || !strings.Contains(err.Error(), "NOPE") {
		t.Errorf("GetMany missing key: err = %v", err)
	}
}

func TestAuthenticatedGetMany(t *testing.T) {
	s, ring := newCountingStore(t, "A", "B")
	_ = s.SetPINHash("somehash")

	oldAuth := authenticateFn
	defer func() { authenticateFn = oldAuth }()

	authenticateFn = func(hash string) error { return fmt.Errorf("auth failed") }
	ring.reads = nil
	if _, err := s.AuthenticatedGetMany([]string{"A"}); err == nil {
		t.Fatal("expected auth failure")
	}
	for _, k := range ring.reads {
		if k == "A" || k == "B" {
			t.Errorf("secret %s read despite failed auth", k)
		}
	}

	authenticateFn = func(hash string) error { return nil }
	ring.reads = nil
	got, err := s.AuthenticatedGetMany([]string{"B"})
	if err != nil {
		t.Fatalf("AuthenticatedGetMany: %v", err)
	}
	if len(got) != 1 || got["B"] != "v-B" {
		t.Errorf("AuthenticatedGetMany = %v", got)
	}
	for _, k := range ring.reads {
		if k == "A" {
			t.Error("unrequested secret A was read")
		}
	}
}

func TestParseSecurityLabel(t *testing.T) {
	tests := []struct {
		name, out, want string
	}{
		{"raw attribute", "attributes:\n    0x00000007 <blob>=\"Passphrase for nokey-v050-test.keychain\"\n    \"acct\"<blob>=\"com.nokey.biometrics\"\n", "Passphrase for nokey-v050-test.keychain"},
		{"labl attribute", "    \"labl\"<blob>=\"Passphrase for nokey.keychain\"\n", "Passphrase for nokey.keychain"},
		{"null label", "    0x00000007 <blob>=<NULL>\n", ""},
		{"no label", "    \"acct\"<blob>=\"com.nokey.biometrics\"\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseSecurityLabel(tt.out); got != tt.want {
				t.Errorf("parseSecurityLabel() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTouchIDLabelMatchesLibrary(t *testing.T) {
	// byteness/keyring labels the item "Passphrase for <KeychainName>.keychain".
	if got, want := touchIDLabel("nokey"), "Passphrase for nokey.keychain"; got != want {
		t.Errorf("touchIDLabel(nokey) = %q, want %q", got, want)
	}
}

// --- Rename ---

// renameErrRing fails Get, Set or Remove for chosen keys, so each step of
// Rename can be broken on its own.
type renameErrRing struct {
	mockRing
	getErr    map[string]error
	setErr    map[string]error
	removeErr map[string]error
	corrupt   bool // store a different value than asked for
}

func newRenameErrRing() *renameErrRing {
	return &renameErrRing{
		mockRing:  *newMockRing(),
		getErr:    map[string]error{},
		setErr:    map[string]error{},
		removeErr: map[string]error{},
	}
}

func (m *renameErrRing) Get(key string) (keyring.Item, error) {
	if err := m.getErr[key]; err != nil {
		return keyring.Item{}, err
	}
	return m.mockRing.Get(key)
}

func (m *renameErrRing) Set(item keyring.Item) error {
	if err := m.setErr[item.Key]; err != nil {
		return err
	}
	if m.corrupt {
		item.Data = []byte("corrupted")
	}
	return m.mockRing.Set(item)
}

func (m *renameErrRing) Remove(key string) error {
	if err := m.removeErr[key]; err != nil {
		return err
	}
	return m.mockRing.Remove(key)
}

func TestStore_Rename(t *testing.T) {
	ring := newMockRing()
	s := NewWithRing(ring, "test")
	if err := s.Set("OLD", "secret-value"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Rename("OLD", "NEW"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := s.Get("OLD"); err == nil {
		t.Error("OLD should be gone after Rename")
	}
	got, err := s.Get("NEW")
	if err != nil || got != "secret-value" {
		t.Errorf("Get(NEW) = %q, %v; want secret-value", got, err)
	}
	if label := ring.items["NEW"].Label; label != "nokey: NEW" {
		t.Errorf("label = %q, want %q", label, "nokey: NEW")
	}
	// The cache must not keep serving the old name.
	if _, ok := s.cache["OLD"]; ok {
		t.Error("cache still holds OLD")
	}
}

func TestStore_Rename_Rejects(t *testing.T) {
	tests := []struct {
		name, old, new, want string
	}{
		{"empty old", "", "NEW", "cannot be empty"},
		{"empty new", "OLD", "", "cannot be empty"},
		{"internal old", "__nokey_pin_hash", "NEW", "reserved prefix"},
		{"internal new", "OLD", "__nokey_pin_hash", "reserved prefix"},
		{"invalid new", "OLD", "bad name", "invalid secret name"},
		{"same name", "OLD", "OLD", "same"},
		{"missing old", "MISSING", "NEW", "secret not found"},
		{"existing new", "OLD", "TAKEN", "already exists"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestStore()
			_ = s.Set("OLD", "v1")
			_ = s.Set("TAKEN", "v2")
			_ = s.SetInternal("__nokey_pin_hash", "h")
			err := s.Rename(tt.old, tt.new)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Rename(%q, %q) error = %v, want it to contain %q", tt.old, tt.new, err, tt.want)
			}
			// Nothing may change on a rejected rename.
			for k, v := range map[string]string{"OLD": "v1", "TAKEN": "v2", "__nokey_pin_hash": "h"} {
				get := s.Get
				if strings.HasPrefix(k, "__nokey_") {
					get = s.GetInternal
				}
				if got, _ := get(k); got != v {
					t.Errorf("%s = %q after rejected rename, want %q", k, got, v)
				}
			}
		})
	}
}

func TestStore_Rename_KeysError(t *testing.T) {
	ring := &errorRing{mockRing: *newMockRing()}
	s := NewWithRing(ring, "test")
	_ = s.Set("OLD", "v")
	ring.keysErr = errors.New("keys failed")
	if err := s.Rename("OLD", "NEW"); err == nil || !strings.Contains(err.Error(), "failed to list") {
		t.Errorf("error = %v, want 'failed to list'", err)
	}
}

func TestStore_Rename_GetError(t *testing.T) {
	ring := newRenameErrRing()
	s := NewWithRing(ring, "test")
	_ = ring.mockRing.Set(keyring.Item{Key: "OLD", Data: []byte("v")})
	ring.getErr["OLD"] = errors.New("read failed")
	if err := s.Rename("OLD", "NEW"); err == nil || !strings.Contains(err.Error(), "failed to retrieve") {
		t.Errorf("error = %v, want 'failed to retrieve'", err)
	}
	if _, ok := ring.items["NEW"]; ok {
		t.Error("NEW should not exist after a failed read")
	}
}

func TestStore_Rename_SetError(t *testing.T) {
	ring := newRenameErrRing()
	s := NewWithRing(ring, "test")
	_ = s.Set("OLD", "v")
	ring.setErr["NEW"] = errors.New("write failed")
	if err := s.Rename("OLD", "NEW"); err == nil || !strings.Contains(err.Error(), "failed to store") {
		t.Errorf("error = %v, want 'failed to store'", err)
	}
	if _, ok := ring.items["OLD"]; !ok {
		t.Error("OLD must survive a failed write")
	}
}

func TestStore_Rename_VerifyMismatchRollsBack(t *testing.T) {
	ring := newRenameErrRing()
	s := NewWithRing(ring, "test")
	_ = s.Set("OLD", "v")
	ring.corrupt = true
	if err := s.Rename("OLD", "NEW"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("error = %v, want 'does not match'", err)
	}
	if _, ok := ring.items["NEW"]; ok {
		t.Error("mismatched copy at NEW should be removed")
	}
	if string(ring.items["OLD"].Data) != "v" {
		t.Error("OLD must be untouched when verification fails")
	}
}

func TestStore_Rename_VerifyReadErrorRollsBack(t *testing.T) {
	ring := newRenameErrRing()
	s := NewWithRing(ring, "test")
	_ = s.Set("OLD", "v")
	ring.getErr["NEW"] = errors.New("read back failed")
	if err := s.Rename("OLD", "NEW"); err == nil || !strings.Contains(err.Error(), "failed to verify") {
		t.Errorf("error = %v, want 'failed to verify'", err)
	}
	if _, ok := ring.items["NEW"]; ok {
		t.Error("unverified copy at NEW should be removed")
	}
	if _, ok := ring.items["OLD"]; !ok {
		t.Error("OLD must survive a failed verification")
	}
}

func TestStore_Rename_RemoveOldErrorRollsBack(t *testing.T) {
	ring := newRenameErrRing()
	s := NewWithRing(ring, "test")
	_ = s.Set("OLD", "v")
	ring.removeErr["OLD"] = errors.New("remove failed")
	err := s.Rename("OLD", "NEW")
	if err == nil || !strings.Contains(err.Error(), "failed to delete old secret") {
		t.Fatalf("error = %v, want 'failed to delete old secret'", err)
	}
	if strings.Contains(err.Error(), "could not be removed") {
		t.Errorf("rollback succeeded, error should not mention it failing: %v", err)
	}
	if _, ok := ring.items["NEW"]; ok {
		t.Error("copy at NEW should be rolled back")
	}
	if got, _ := s.Get("OLD"); got != "v" {
		t.Errorf("OLD = %q, want v", got)
	}
}

func TestStore_Rename_RollbackFailureIsReported(t *testing.T) {
	ring := newRenameErrRing()
	s := NewWithRing(ring, "test")
	_ = s.Set("OLD", "v")
	ring.removeErr["OLD"] = errors.New("remove failed")
	ring.removeErr["NEW"] = errors.New("remove new failed")
	err := s.Rename("OLD", "NEW")
	if err == nil || !strings.Contains(err.Error(), "could not be removed") {
		t.Errorf("error = %v, want it to report the leftover copy", err)
	}
}

func TestStore_Set_RefusesSteeringNames(t *testing.T) {
	s := newTestStore()
	for _, name := range []string{"BASH_ENV", "PATH", "LD_PRELOAD", "HTTPS_PROXY", "NODE_OPTIONS"} {
		if err := s.Set(name, "x"); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("Set(%q) error = %v, want a reserved-name refusal", name, err)
		}
	}
	for _, name := range []string{"CARGO_REGISTRY_TOKEN", "GEM_HOST_API_KEY", "OPENAI_API_KEY"} {
		if err := s.Set(name, "x"); err != nil {
			t.Errorf("Set(%q): %v", name, err)
		}
	}
	if err := s.Set("OK_NAME", "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename("OK_NAME", "BASH_ENV"); err == nil {
		t.Error("Rename to BASH_ENV accepted")
	}
}
