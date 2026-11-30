//go:build !darwin

package keyring

// awaitHandover is a no-op off macOS, where no handover runs.
func awaitHandover(keychainPath string) {}

// handOverToDeveloperID is a no-op off macOS, where keychain items don't
// list trusted applications.
func handOverToDeveloperID(keychainPath, service string, list func() ([]string, error)) (int, error) {
	return 0, nil
}

// warnBeforePrompts is a no-op off macOS, where reading a secret never
// prompts per item.
func warnBeforePrompts(keychainPath, service string, accounts []string) (int, error) {
	return 0, nil
}
