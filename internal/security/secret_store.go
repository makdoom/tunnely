package security

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/99designs/keyring"
)

// ErrNotFound is returned when a secret key does not exist in a SecretStore.
var ErrNotFound = errors.New("security: secret not found")

// SecretStore abstracts persistence of sensitive credentials such as private-key passphrases.
type SecretStore interface {
	Set(key, value string) error
	Get(key string) (string, error)
	Delete(key string) error
}

// MemorySecretStore is an in-memory SecretStore implementation for tests.
type MemorySecretStore struct {
	mu      sync.RWMutex
	secrets map[string]string
}

// NewMemorySecretStore returns an empty thread-safe MemorySecretStore.
func NewMemorySecretStore() *MemorySecretStore {
	return &MemorySecretStore{
		secrets: make(map[string]string),
	}
}

func validateKey(key string) error {
	if key == "" {
		return fmt.Errorf("security: secret key must not be empty")
	}
	return nil
}

func (m *MemorySecretStore) Set(key, value string) error {
	if err := validateKey(key); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets[key] = value

	return nil

}

func (m *MemorySecretStore) Get(key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	val, ok := m.secrets[key]
	if !ok {
		return "", ErrNotFound
	}
	return val, nil
}

func (m *MemorySecretStore) Delete(key string) error {
	if err := validateKey(key); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.secrets, key)
	return nil
}

// KeyringSecretStore persists secrets using 99designs/keyring.
type KeyringSecretStore struct {
	ring keyring.Keyring
}

// NewKeyringSecretStore opens the platform native keyring (macOS Keychain on darwin).
func NewKeyringSecretStore(serviceName string) (*KeyringSecretStore, error) {
	if serviceName == "" {
		return nil, fmt.Errorf("security: serviceName must not be empty")
	}
	ring, err := keyring.Open(keyring.Config{
		ServiceName: serviceName,
		AllowedBackends: []keyring.BackendType{
			keyring.KeychainBackend,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("security: open keyring: %w", err)
	}
	return &KeyringSecretStore{ring: ring}, nil
}

// NewFileKeyringSecretStore opens an encrypted file-backed keyring in dir for local dev and testing.
func NewFileKeyringSecretStore(serviceName, dir, passphrase string) (*KeyringSecretStore, error) {
	if serviceName == "" {
		return nil, fmt.Errorf("security: serviceName must not be empty")
	}
	if dir == "" {
		return nil, fmt.Errorf("security: dir must not be empty")
	}
	ring, err := keyring.Open(keyring.Config{
		ServiceName:      serviceName,
		AllowedBackends:  []keyring.BackendType{keyring.FileBackend},
		FileDir:          dir,
		FilePasswordFunc: func(_ string) (string, error) { return passphrase, nil },
	})
	if err != nil {
		return nil, fmt.Errorf("security: open file keyring: %w", err)
	}
	return &KeyringSecretStore{ring: ring}, nil
}

func (k *KeyringSecretStore) Set(key, value string) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if err := k.ring.Set(keyring.Item{
		Key:  key,
		Data: []byte(value),
	}); err != nil {
		return fmt.Errorf("security: set secret: %w", err)
	}
	return nil
}

func (k *KeyringSecretStore) Get(key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	item, err := k.ring.Get(key)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) || errors.Is(err, os.ErrNotExist) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("security: get secret: %w", err)
	}
	return string(item.Data), nil
}

func (k *KeyringSecretStore) Delete(key string) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if err := k.ring.Remove(key); err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("security: delete secret: %w", err)
	}
	return nil
}
