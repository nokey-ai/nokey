package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nokey-ai/nokey/internal/config"
	nokeyKeyring "github.com/nokey-ai/nokey/internal/keyring"
	"golang.org/x/crypto/nacl/secretbox"
)

const (
	// AuditLogKey is the keyring key where encrypted audit log is stored
	AuditLogKey = "__nokey_audit_log__"

	// AuditEncryptionKeyKey is where the encryption key for audit logs is stored
	AuditEncryptionKeyKey = "__nokey_audit_encryption_key__"

	// AuditChainHeadKey is the keyring key for the hash chain head checkpoint
	AuditChainHeadKey = "__nokey_audit_chain_head__"

	auditLogFileName  = "audit.log"
	chainHeadFileName = "chain_head.json"
	hmacDerivationTag = "nokey-audit-chain-v1"

	// zeroHMAC is the prev_hmac for the first entry in a chain
	zeroHMAC = "0000000000000000000000000000000000000000000000000000000000000000"
)

// AuditLogDir returns the directory for audit log files. Overridable for testing.
var AuditLogDir = config.ConfigDir

// storedEntry wraps an AuditEntry with chain metadata. Internal to storage.
type storedEntry struct {
	Entry    AuditEntry `json:"entry"`
	PrevHMAC string     `json:"prev_hmac"`
}

// chainHead is persisted in a file beside audit.log to detect truncation.
type chainHead struct {
	HMAC  string `json:"hmac"`
	Count int    `json:"count"`
}

// AuditEntry represents a single audit log entry
type AuditEntry struct {
	Timestamp    time.Time `json:"timestamp"`       // UTC timestamp
	SecretNames  []string  `json:"secret_names"`    // Names of secrets accessed (never values)
	Command      string    `json:"command"`         // Command executed
	AuthMethod   string    `json:"auth_method"`     // "pin" or "none"
	Success      bool      `json:"success"`         // Whether operation succeeded
	User         string    `json:"user"`            // OS username
	Hostname     string    `json:"hostname"`        // Machine hostname
	PID          int       `json:"pid"`             // Process ID
	ErrorMessage string    `json:"error,omitempty"` // Error message if failed
	Operation    string    `json:"operation"`       // e.g. "exec", "set", "rename", "mcp:exec"
}

// AuditLog contains all audit entries and any integrity warnings.
type AuditLog struct {
	Entries  []AuditEntry `json:"entries"`
	Warnings []string     `json:"-"`
}

// NewAuditEntry creates a new audit entry with system info populated
func NewAuditEntry(operation, command, authMethod string, secretNames []string, success bool, errorMsg string) *AuditEntry {
	// Get system information
	username := "unknown"
	if u, err := user.Current(); err == nil {
		username = u.Username
	}

	hostname := "unknown"
	if h, err := os.Hostname(); err == nil {
		hostname = h
	}

	return &AuditEntry{
		Timestamp:    time.Now().UTC(),
		SecretNames:  secretNames,
		Command:      command,
		AuthMethod:   authMethod,
		Success:      success,
		User:         username,
		Hostname:     hostname,
		PID:          os.Getpid(),
		ErrorMessage: errorMsg,
		Operation:    operation,
	}
}

// Load reads the audit log from the encrypted file with chain verification.
func Load(store *nokeyKeyring.Store) (*AuditLog, error) {
	encKey, err := encryptionKey(store, false)
	if err != nil {
		return nil, fmt.Errorf("failed to get encryption key: %w", err)
	}

	unlock, err := lockAuditDirForLoad()
	if err != nil {
		return nil, err
	}
	defer unlock()

	if encKey == nil {
		if encKey, err = getOrCreateEncryptionKey(store); err != nil {
			return nil, fmt.Errorf("failed to get encryption key: %w", err)
		}
	}
	hmacKey := deriveHMACKey(encKey)

	filePath, err := auditLogPath()
	if err != nil {
		return nil, err
	}

	chPath, err := chainHeadPath()
	if err != nil {
		return nil, err
	}

	// Auto-migrate from old keyring format if needed
	if err := migrateFromKeyring(store, encKey, hmacKey, filePath); err != nil {
		return nil, fmt.Errorf("failed to migrate audit log: %w", err)
	}

	// Migrate chain head from keyring to file (one-time, after audit log migration)
	if err := migrateChainHeadFromKeyring(store, chPath); err != nil {
		return nil, fmt.Errorf("failed to migrate chain head: %w", err)
	}

	head, err := loadChainHead(chPath)
	if err != nil {
		return nil, err
	}

	return readAndVerifyFile(filePath, encKey, hmacKey, head)
}

// recordMu serializes the load-head / append / save-head sequence in
// Record so concurrent in-process callers (e.g. parallel MCP tool calls)
// cannot interleave and produce a broken hash chain. lockAuditDir does the
// same across processes.
var recordMu sync.Mutex

// Record appends a new entry to the audit log file with chain integrity.
// maxEntries and retentionDays control lazy compaction (triggered at 2x maxEntries).
func Record(store *nokeyKeyring.Store, entry *AuditEntry, maxEntries, retentionDays int) error {
	recordMu.Lock()
	defer recordMu.Unlock()

	// Fetch the key before taking the audit lock: a Keychain prompt lasts as
	// long as the user takes to answer it, and every other nokey process
	// would wait on the lock meanwhile. Only creating the key waits for the
	// lock, so that two first writers agree on one.
	encKey, err := encryptionKey(store, false)
	if err != nil {
		return fmt.Errorf("failed to get encryption key: %w", err)
	}

	unlock, err := lockAuditDir()
	if err != nil {
		return err
	}
	defer unlock()

	if encKey == nil {
		if encKey, err = getOrCreateEncryptionKey(store); err != nil {
			return fmt.Errorf("failed to get encryption key: %w", err)
		}
	}
	hmacKey := deriveHMACKey(encKey)

	filePath, err := auditLogPath()
	if err != nil {
		return err
	}

	chPath, err := chainHeadPath()
	if err != nil {
		return err
	}

	// Auto-migrate from old keyring format if needed
	if err := migrateFromKeyring(store, encKey, hmacKey, filePath); err != nil {
		return fmt.Errorf("failed to migrate audit log: %w", err)
	}

	// Migrate chain head from keyring to file (one-time, after audit log migration)
	if err := migrateChainHeadFromKeyring(store, chPath); err != nil {
		return fmt.Errorf("failed to migrate chain head: %w", err)
	}

	removeStaleChainHeadTemps(chPath)

	head, err := loadChainHead(chPath)
	if err != nil {
		return err
	}

	// Lazy compaction when file grows to 2x max entries
	if maxEntries > 0 && head.Count >= 2*maxEntries {
		if err := compactFile(filePath, chPath, encKey, hmacKey, maxEntries, retentionDays); err != nil {
			return fmt.Errorf("failed to compact audit log: %w", err)
		}
		// Reload head after compaction
		head, err = loadChainHead(chPath)
		if err != nil {
			return err
		}
	}

	// Determine prev HMAC for this entry
	prevHMAC := head.HMAC
	if prevHMAC == "" {
		prevHMAC = zeroHMAC
	}

	// Build stored entry
	se := storedEntry{Entry: *entry, PrevHMAC: prevHMAC}

	lineBytes, err := encryptEntry(&se, encKey)
	if err != nil {
		return err
	}

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
		return fmt.Errorf("failed to create audit log directory: %w", err)
	}

	// Append to file
	f, err := os.OpenFile(filePath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return fmt.Errorf("failed to open audit log: %w", err)
	}
	if _, err := f.Write(append(lineBytes, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write audit entry: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close audit log: %w", err)
	}

	// Update chain head
	newHMAC := computeLineHMAC(hmacKey, lineBytes)
	head.HMAC = newHMAC
	head.Count++

	return saveChainHead(chPath, head)
}

// compactFile rewrites the audit log keeping only entries that pass retention.
// Resets the hash chain from scratch.
func compactFile(filePath, chainHeadPath string, encKey *[32]byte, hmacKey []byte, maxEntries, retentionDays int) error {
	// Read all entries from current file
	head, err := loadChainHead(chainHeadPath)
	if err != nil {
		return err
	}
	log, err := readAndVerifyFile(filePath, encKey, hmacKey, head)
	if err != nil {
		return fmt.Errorf("failed to read audit log for compaction: %w", err)
	}

	// Apply retention policy
	log.ApplyRetentionPolicy(maxEntries, retentionDays)

	// Write survivors to temp file with fresh chain
	tmpPath := filePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create temp audit log: %w", err)
	}

	prevHMAC := zeroHMAC
	var lastHMAC string
	count := 0

	for _, entry := range log.Entries {
		se := storedEntry{Entry: entry, PrevHMAC: prevHMAC}
		lineBytes, err := encryptEntry(&se, encKey)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if _, err := f.Write(append(lineBytes, '\n')); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return fmt.Errorf("failed to write compacted entry: %w", err)
		}
		lastHMAC = computeLineHMAC(hmacKey, lineBytes)
		prevHMAC = lastHMAC
		count++
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to close temp audit log: %w", err)
	}

	// Atomic rename
	if err := os.Rename(tmpPath, filePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to replace audit log: %w", err)
	}

	// Update chain head
	newHead := &chainHead{HMAC: lastHMAC, Count: count}
	return saveChainHead(chainHeadPath, newHead)
}

// Clear removes the audit log file and chain head file.
func Clear(store *nokeyKeyring.Store) error {
	unlock, err := lockAuditDir()
	if err != nil {
		return err
	}
	defer unlock()

	filePath, err := auditLogPath()
	if err != nil {
		return err
	}

	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove audit log: %w", err)
	}

	// Clean up chain head file
	chPath, chErr := chainHeadPath()
	if chErr == nil {
		_ = os.Remove(chPath)
	}

	// Clean up legacy keyring keys if present
	_ = store.DeleteInternal(AuditChainHeadKey)
	_ = store.DeleteInternal(AuditLogKey)

	return nil
}

// migrateFromKeyring converts the old keyring-based audit log to the new file format.
// No-op if old key doesn't exist or file already exists.
func migrateFromKeyring(store *nokeyKeyring.Store, encKey *[32]byte, hmacKey []byte, filePath string) error {
	// If audit file already exists, migration is done or unnecessary.
	// Skip the keyring lookup entirely to avoid a keychain prompt.
	if _, err := os.Stat(filePath); err == nil {
		return nil
	}

	// Check if old keyring blob exists
	oldData, err := store.GetInternal(AuditLogKey)
	if err != nil {
		if nokeyKeyring.IsNotFound(err) {
			return nil // Nothing to migrate
		}
		return fmt.Errorf("failed to read old audit log: %w", err)
	}

	// Decrypt old blob
	decrypted, err := decrypt([]byte(oldData), encKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt old audit log: %w", err)
	}

	var oldLog struct {
		Entries []AuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(decrypted, &oldLog); err != nil {
		return fmt.Errorf("failed to parse old audit log: %w", err)
	}

	if len(oldLog.Entries) == 0 {
		// Nothing to write, just delete old key
		_ = store.DeleteInternal(AuditLogKey)
		return nil
	}

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
		return fmt.Errorf("failed to create audit log directory: %w", err)
	}

	// Write each entry to file with chain
	f, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("failed to create audit log file: %w", err)
	}

	prevHMAC := zeroHMAC
	var lastHMAC string
	count := 0

	for _, entry := range oldLog.Entries {
		se := storedEntry{Entry: entry, PrevHMAC: prevHMAC}
		lineBytes, err := encryptEntry(&se, encKey)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(filePath)
			return err
		}
		if _, err := f.Write(append(lineBytes, '\n')); err != nil {
			_ = f.Close()
			_ = os.Remove(filePath)
			return fmt.Errorf("failed to write migrated entry: %w", err)
		}
		lastHMAC = computeLineHMAC(hmacKey, lineBytes)
		prevHMAC = lastHMAC
		count++
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(filePath)
		return fmt.Errorf("failed to close audit log: %w", err)
	}

	// Save chain head to file alongside the audit log
	chPath := filepath.Join(filepath.Dir(filePath), chainHeadFileName)
	head := &chainHead{HMAC: lastHMAC, Count: count}
	if err := saveChainHead(chPath, head); err != nil {
		return err
	}

	// Delete old keyring blob
	_ = store.DeleteInternal(AuditLogKey)

	return nil
}

// encryptEntry serializes and encrypts a storedEntry, returning base64-encoded bytes.
func encryptEntry(se *storedEntry, encKey *[32]byte) ([]byte, error) {
	plaintext, err := json.Marshal(se)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize audit entry: %w", err)
	}
	ciphertext, err := encrypt(plaintext, encKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt audit entry: %w", err)
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(ciphertext)))
	base64.StdEncoding.Encode(encoded, ciphertext)
	return encoded, nil
}

// readAndVerifyFile reads and verifies the audit log file against the chain head.
func readAndVerifyFile(filePath string, encKey *[32]byte, hmacKey []byte, head *chainHead) (*AuditLog, error) {
	f, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return &AuditLog{Entries: []AuditEntry{}}, nil
		}
		return nil, fmt.Errorf("failed to open audit log: %w", err)
	}
	defer f.Close()

	var entries []AuditEntry
	var warnings []string
	expectedPrevHMAC := zeroHMAC
	var lastLineHMAC string
	lineCount := 0
	decryptFailCount := 0

	scanner := bufio.NewScanner(f)
	// Allow up to 1MB per line for large encrypted entries
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		lineCount++

		// Compute HMAC of this line
		lineHMAC := computeLineHMAC(hmacKey, line)

		// Decode and decrypt
		ciphertext, err := base64.StdEncoding.DecodeString(string(line))
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("line %d: base64 decode failed", lineCount))
			expectedPrevHMAC = lineHMAC
			lastLineHMAC = lineHMAC
			continue
		}

		plaintext, err := decrypt(ciphertext, encKey)
		if err != nil {
			decryptFailCount++
			expectedPrevHMAC = lineHMAC
			lastLineHMAC = lineHMAC
			continue
		}

		var se storedEntry
		if err := json.Unmarshal(plaintext, &se); err != nil {
			warnings = append(warnings, fmt.Sprintf("line %d: JSON parse failed", lineCount))
			expectedPrevHMAC = lineHMAC
			lastLineHMAC = lineHMAC
			continue
		}

		// Verify chain link
		if se.PrevHMAC != expectedPrevHMAC {
			warnings = append(warnings, fmt.Sprintf("line %d: chain break detected (expected prev_hmac %s..., got %s...)",
				lineCount, truncHex(expectedPrevHMAC), truncHex(se.PrevHMAC)))
		}

		entries = append(entries, se.Entry)
		expectedPrevHMAC = lineHMAC
		lastLineHMAC = lineHMAC
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read audit log: %w", err)
	}

	// Summarize decryption failures
	if decryptFailCount > 0 {
		if decryptFailCount == lineCount {
			warnings = append(warnings, fmt.Sprintf("all %d entries failed decryption (encryption key was likely reset — consider running 'nokey audit clear')", decryptFailCount))
		} else {
			warnings = append(warnings, fmt.Sprintf("%d entries failed decryption (possible tampering)", decryptFailCount))
		}
	}

	// Verify against chain head checkpoint
	if head.Count > 0 {
		if lineCount < head.Count {
			warnings = append(warnings, fmt.Sprintf("truncation detected: expected %d entries, found %d", head.Count, lineCount))
		}
		if lineCount > head.Count {
			warnings = append(warnings, fmt.Sprintf("appended entries detected: expected %d entries, found %d (possible tampering)", head.Count, lineCount))
		}
		if lineCount > 0 && lastLineHMAC != head.HMAC {
			if lineCount == head.Count {
				warnings = append(warnings, "chain head HMAC mismatch (possible tampering of last entry)")
			}
		}
	}

	return &AuditLog{Entries: entries, Warnings: warnings}, nil
}

// ApplyRetentionPolicy removes old entries based on count and age
func (a *AuditLog) ApplyRetentionPolicy(maxEntries int, retentionDays int) {
	if len(a.Entries) == 0 {
		return
	}

	// Sort by timestamp (oldest first)
	sort.Slice(a.Entries, func(i, j int) bool {
		return a.Entries[i].Timestamp.Before(a.Entries[j].Timestamp)
	})

	// Remove entries older than retention period; retentionDays <= 0 means
	// no age limit (a cutoff of "now" would otherwise delete everything).
	validEntries := a.Entries
	if retentionDays > 0 {
		cutoffDate := time.Now().UTC().AddDate(0, 0, -retentionDays)
		validEntries = make([]AuditEntry, 0, len(a.Entries))
		for _, entry := range a.Entries {
			if entry.Timestamp.After(cutoffDate) {
				validEntries = append(validEntries, entry)
			}
		}
	}

	// Keep only the most recent maxEntries
	if len(validEntries) > maxEntries {
		validEntries = validEntries[len(validEntries)-maxEntries:]
	}

	a.Entries = validEntries
}

// FilterOptions selects audit entries; zero-value fields match everything.
type FilterOptions struct {
	Since      *time.Time
	SecretName string
	Command    string
	Operation  string
	Limit      int
}

// Filter returns entries matching the criteria
func (a *AuditLog) Filter(opts FilterOptions) []AuditEntry {
	filtered := make([]AuditEntry, 0)

	for _, entry := range a.Entries {
		// Filter by time
		if opts.Since != nil && entry.Timestamp.Before(*opts.Since) {
			continue
		}

		// Filter by secret name
		if opts.SecretName != "" {
			found := false
			for _, name := range entry.SecretNames {
				if name == opts.SecretName {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}

		// Filter by command
		if opts.Command != "" && entry.Command != opts.Command {
			continue
		}

		// Filter by operation
		if opts.Operation != "" && entry.Operation != opts.Operation {
			continue
		}

		filtered = append(filtered, entry)
	}

	// Sort by timestamp (most recent first)
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].Timestamp.After(filtered[j].Timestamp)
	})

	// Apply limit
	if opts.Limit > 0 && len(filtered) > opts.Limit {
		filtered = filtered[:opts.Limit]
	}

	return filtered
}

// ExportJSON exports the audit log as JSON
func (a *AuditLog) ExportJSON(entries []AuditEntry) ([]byte, error) {
	return json.MarshalIndent(entries, "", "  ")
}

// ExportCSV exports the audit log as CSV
func (a *AuditLog) ExportCSV(entries []AuditEntry) ([]byte, error) {
	var b strings.Builder

	// CSV header
	b.WriteString("Timestamp,Operation,Command,Secrets,AuthMethod,Success,User,Hostname,PID,Error\n")

	for _, entry := range entries {
		secretsStr := ""
		if len(entry.SecretNames) > 0 {
			secretsJSON, _ := json.Marshal(entry.SecretNames)
			secretsStr = string(secretsJSON)
		}

		fmt.Fprintf(&b, "%s,%s,%s,%s,%s,%t,%s,%s,%d,%s\n",
			entry.Timestamp.Format(time.RFC3339),
			entry.Operation,
			csvEscape(entry.Command),
			csvEscape(secretsStr),
			entry.AuthMethod,
			entry.Success,
			csvEscape(entry.User),
			csvEscape(entry.Hostname),
			entry.PID,
			csvEscape(entry.ErrorMessage),
		)
	}

	return []byte(b.String()), nil
}

// csvEscape escapes a string for CSV output
func csvEscape(s string) string {
	// If contains comma, quote, or newline, wrap in quotes and escape quotes
	needsQuotes := false
	for _, c := range s {
		if c == ',' || c == '"' || c == '\n' {
			needsQuotes = true
			break
		}
	}

	if !needsQuotes {
		return s
	}

	// Escape quotes by doubling them
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, c := range s {
		if c == '"' {
			b.WriteString("\"\"")
		} else {
			b.WriteRune(c)
		}
	}
	b.WriteByte('"')

	return b.String()
}

// auditLogPath returns the full path to the audit log file.
func auditLogPath() (string, error) {
	dir, err := AuditLogDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, auditLogFileName), nil
}

// chainHeadPath returns the full path to the chain head file.
func chainHeadPath() (string, error) {
	dir, err := AuditLogDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, chainHeadFileName), nil
}

// truncHex returns the first 8 chars of a hex string for display.
func truncHex(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// deriveHMACKey derives a separate HMAC key from the encryption key.
func deriveHMACKey(encKey *[32]byte) []byte {
	mac := hmac.New(sha256.New, encKey[:])
	mac.Write([]byte(hmacDerivationTag))
	return mac.Sum(nil)
}

// computeLineHMAC returns the hex-encoded HMAC-SHA256 of lineBytes.
func computeLineHMAC(hmacKey, lineBytes []byte) string {
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(lineBytes)
	return hex.EncodeToString(mac.Sum(nil))
}

// loadChainHead reads the chain head checkpoint from a file.
// Returns a zero-value chainHead if the file does not exist.
func loadChainHead(chainHeadPath string) (*chainHead, error) {
	data, err := os.ReadFile(chainHeadPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &chainHead{}, nil
		}
		return nil, fmt.Errorf("failed to load chain head: %w", err)
	}
	var head chainHead
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("failed to parse chain head: %w", err)
	}
	return &head, nil
}

// saveChainHead writes the chain head checkpoint atomically to a file.
func saveChainHead(chainHeadPath string, head *chainHead) error {
	data, err := json.Marshal(head)
	if err != nil {
		return fmt.Errorf("failed to serialize chain head: %w", err)
	}
	// A unique temp name, so a writer that does not take the audit lock
	// cannot rename another's half-written head into place.
	f, err := os.CreateTemp(filepath.Dir(chainHeadPath), chainHeadFileName+".*.tmp")
	if err != nil {
		return fmt.Errorf("failed to write chain head: %w", err)
	}
	tmpPath := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to write chain head: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to write chain head: %w", err)
	}
	if err := os.Rename(tmpPath, chainHeadPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to save chain head: %w", err)
	}
	return nil
}

// removeStaleChainHeadTemps deletes chain head temp files that a writer left
// behind by dying between write and rename, including the fixed
// chain_head.json.tmp older versions used. Callers hold the audit lock, so
// no live writer owns one.
//
// Names are matched by hand rather than with filepath.Glob, which would read
// any [, * or ? in the config dir's own path as pattern syntax.
func removeStaleChainHeadTemps(chainHeadPath string) {
	dir := filepath.Dir(chainHeadPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, chainHeadFileName) && strings.HasSuffix(name, ".tmp") && !e.IsDir() {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// migrateChainHeadFromKeyring moves the chain head from keyring to file.
// No-op if the file already exists or the keyring has no chain head.
func migrateChainHeadFromKeyring(store *nokeyKeyring.Store, chainHeadPath string) error {
	if _, err := os.Stat(chainHeadPath); err == nil {
		return nil // already migrated
	}
	data, err := store.GetInternal(AuditChainHeadKey)
	if err != nil {
		if nokeyKeyring.IsNotFound(err) {
			return nil // nothing to migrate
		}
		return fmt.Errorf("failed to read chain head from keyring: %w", err)
	}
	// Validate it parses before writing
	var head chainHead
	if err := json.Unmarshal([]byte(data), &head); err != nil {
		return fmt.Errorf("failed to parse chain head from keyring: %w", err)
	}
	if err := saveChainHead(chainHeadPath, &head); err != nil {
		return err
	}
	_ = store.DeleteInternal(AuditChainHeadKey)
	return nil
}

// ResetEncKeyCache clears the in-process encryption key cache.
// Exported for use in tests that swap the keyring store between runs.
func ResetEncKeyCache() {
	cachedEncKeyMu.Lock()
	cachedEncKey = nil
	cachedEncKeyMu.Unlock()
}

// cachedEncKey holds the audit encryption key for the lifetime of the process.
// The key never changes once created (Clear does not delete it), so caching
// avoids repeated keychain prompts — especially for MCP where each audit call
// creates a fresh keyring Store. If key rotation is ever added, this cache
// must be invalidated.
var (
	cachedEncKey   *[32]byte
	cachedEncKeyMu sync.Mutex
)

// getOrCreateEncryptionKey retrieves or creates the encryption key for audit logs.
// The lock is held across the load so that concurrent first callers do not each
// trigger their own keyring write — that race would cost an extra keychain prompt.
func getOrCreateEncryptionKey(store *nokeyKeyring.Store) (*[32]byte, error) {
	return encryptionKey(store, true)
}

// encryptionKey is getOrCreateEncryptionKey, except that with create false it
// returns nil rather than create a key that does not exist yet.
func encryptionKey(store *nokeyKeyring.Store, create bool) (*[32]byte, error) {
	cachedEncKeyMu.Lock()
	defer cachedEncKeyMu.Unlock()
	if cachedEncKey != nil {
		return cachedEncKey, nil
	}
	key, err := loadOrCreateEncryptionKey(store, create)
	if err != nil || key == nil {
		return nil, err
	}
	cachedEncKey = key
	return key, nil
}

func loadOrCreateEncryptionKey(store *nokeyKeyring.Store, create bool) (*[32]byte, error) {
	// Try to load existing key
	keyStr, err := store.GetInternal(AuditEncryptionKeyKey)
	if err == nil {
		decoded, decErr := base64.StdEncoding.DecodeString(keyStr)
		if decErr == nil && len(decoded) == 32 {
			var key [32]byte
			copy(key[:], decoded)
			return &key, nil
		}
		return nil, fmt.Errorf("invalid encryption key length")
	}

	// Only a key that isn't there may be created. A read that failed for
	// another reason, such as a denied keychain prompt, leaves the stored key
	// in place, and writing a new one over it would make the existing log
	// unreadable.
	if !nokeyKeyring.IsNotFound(err) {
		return nil, fmt.Errorf("failed to read encryption key: %w", err)
	}

	if !create {
		return nil, nil
	}

	// Key doesn't exist, create new one
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("failed to generate encryption key: %w", err)
	}

	// Store as base64 to prevent null-byte truncation
	if err := store.SetInternal(AuditEncryptionKeyKey, base64.StdEncoding.EncodeToString(key[:])); err != nil {
		return nil, fmt.Errorf("failed to store encryption key: %w", err)
	}

	return &key, nil
}

// encrypt encrypts data using NaCl secretbox
func encrypt(data []byte, key *[32]byte) ([]byte, error) {
	// Generate random nonce
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}

	// Encrypt
	encrypted := secretbox.Seal(nonce[:], data, &nonce, key)
	return encrypted, nil
}

// decrypt decrypts data using NaCl secretbox
func decrypt(data []byte, key *[32]byte) ([]byte, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("encrypted data too short")
	}

	// Extract nonce
	var nonce [24]byte
	copy(nonce[:], data[:24])

	// Decrypt
	decrypted, ok := secretbox.Open(nil, data[24:], &nonce, key)
	if !ok {
		return nil, fmt.Errorf("decryption failed")
	}

	return decrypted, nil
}
