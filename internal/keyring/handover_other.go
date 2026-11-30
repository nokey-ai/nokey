//go:build !darwin

package keyring

// awaitHandover is a no-op off macOS, where no handover runs.
func awaitHandover(keychainPath string) {}

// handOverToDeveloperID is a no-op off macOS, where keychain items don't
// list trusted applications.
func handOverToDeveloperID(keychainPath, service string, list func() ([]string, error)) (int, error) {
	return 0, nil
}
