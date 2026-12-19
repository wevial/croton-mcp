//go:build !darwin

package main

// Only the macOS login Keychain may hold an upload pairing.
func openKeychain() (keychain, error) {
	return nil, errKeychainUnavailable
}
