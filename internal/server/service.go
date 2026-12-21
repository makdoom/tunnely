package server

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/makdoom/tunnely/internal/security"
)

// Service manages Server Profiles and their Keychain passphrase references.
type Service struct {
	repo    *Repository
	secrets security.SecretStore
	now     func() time.Time
}

// NewService constructs a Service backed by repo and secrets.
func NewService(repo *Repository, secrets security.SecretStore) *Service {
	return &Service{
		repo:    repo,
		secrets: secrets,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Create validates and persists a new Server Profile.
func (s *Service) Create(input SaveProfileInput) (ServerProfile, error) {
	normalized, err := normalizeAndValidate(input)
	if err != nil {
		return ServerProfile{}, err
	}

	id := uuid.NewString()
	now := s.now().Format(time.RFC3339Nano)
	var secretKey string
	if normalized.Passphrase != "" {
		secretKey = passphraseSecretKey(id)
		if err := s.secrets.Set(secretKey, normalized.Passphrase); err != nil {
			return ServerProfile{}, fmt.Errorf("servers: store passphrase: %w", err)
		}
	}

	profile := buildProfile(id, normalized, secretKey, now, now)
	if err := s.repo.Create(profile); err != nil {
		if secretKey != "" {
			_ = s.secrets.Delete(secretKey)
		}
		return ServerProfile{}, err
	}
	return profile, nil
}

func buildProfile(id string, input SaveProfileInput, secretKey, createdAt, updatedAt string) ServerProfile {
	return ServerProfile{
		ID:                  id,
		Name:                input.Name,
		Host:                input.Host,
		Port:                input.Port,
		Username:            input.Username,
		AuthMethod:          input.AuthMethod,
		PrivateKeyPath:      input.PrivateKeyPath,
		HasPassphrase:       secretKey != "",
		PassphraseSecretKey: secretKey,
		Tags:                input.Tags,
		IsFavorite:          input.IsFavorite,
		CreatedAt:           createdAt,
		UpdatedAt:           updatedAt,
	}
}

// Get returns a Server Profile by ID.
func (s *Service) Get(id string) (ServerProfile, error) {
	if err := validateID(id); err != nil {
		return ServerProfile{}, err
	}
	return s.repo.Get(id)
}

func validateID(id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%w: id must not be empty", ErrValidation)
	}
	return nil
}

// List returns Server Profiles matching the given filter.
func (s *Service) List(filter ListFilter) ([]ServerProfile, error) {
	return s.repo.List(filter)
}

// Update validates and updates an existing Server Profile and its passphrase reference.
func (s *Service) Update(id string, input SaveProfileInput) (ServerProfile, error) {
	if err := validateID(id); err != nil {
		return ServerProfile{}, err
	}
	normalized, err := normalizeAndValidate(input)
	if err != nil {
		return ServerProfile{}, err
	}

	existing, err := s.repo.Get(id)
	if err != nil {
		return ServerProfile{}, err
	}

	secretKey := existing.PassphraseSecretKey
	clearSecret := normalized.ClearPassphrase || normalized.AuthMethod == AuthMethodSSHAgent
	switch {
	case clearSecret:
		if secretKey != "" {
			if err := s.secrets.Delete(secretKey); err != nil {
				return ServerProfile{}, fmt.Errorf("servers: delete passphrase: %w", err)
			}
			secretKey = ""
		}
	case normalized.Passphrase != "":
		if secretKey == "" {
			secretKey = passphraseSecretKey(id)
		}
		if err := s.secrets.Set(secretKey, normalized.Passphrase); err != nil {
			return ServerProfile{}, fmt.Errorf("servers: store passphrase: %w", err)
		}
	}

	updated := buildProfile(existing.ID, normalized, secretKey, existing.CreatedAt, s.now().Format(time.RFC3339Nano))
	if err := s.repo.Update(updated); err != nil {
		return ServerProfile{}, err
	}
	return updated, nil
}

// SetFavorite updates only the favorite flag of an existing Server Profile.
func (s *Service) SetFavorite(id string, favorite bool) (ServerProfile, error) {
	if err := validateID(id); err != nil {
		return ServerProfile{}, err
	}
	existing, err := s.repo.Get(id)
	if err != nil {
		return ServerProfile{}, err
	}
	existing.IsFavorite = favorite
	existing.UpdatedAt = s.now().Format(time.RFC3339Nano)
	if err := s.repo.Update(existing); err != nil {
		return ServerProfile{}, err
	}
	return existing, nil
}

// Delete removes a Server Profile and any stored passphrase in SecretStore.
func (s *Service) Delete(id string) error {
	if err := validateID(id); err != nil {
		return err
	}
	existing, err := s.repo.Get(id)
	if err != nil {
		return err
	}
	if existing.PassphraseSecretKey != "" {
		if err := s.secrets.Delete(existing.PassphraseSecretKey); err != nil {
			return fmt.Errorf("servers: delete passphrase: %w", err)
		}
	}
	return s.repo.Delete(id)
}

func passphraseSecretKey(profileID string) string {
	return "server-profile:" + profileID + ":passphrase"
}

func normalizeAndValidate(input SaveProfileInput) (SaveProfileInput, error) {
	out := input
	out.Host = strings.TrimSpace(out.Host)
	out.Username = strings.TrimSpace(out.Username)
	out.Name = strings.TrimSpace(out.Name)
	out.PrivateKeyPath = strings.TrimSpace(out.PrivateKeyPath)

	if out.Host == "" {
		return SaveProfileInput{}, fmt.Errorf("%w: host must not be empty", ErrValidation)
	}
	if out.Username == "" {
		return SaveProfileInput{}, fmt.Errorf("%w: username must not be empty", ErrValidation)
	}
	if out.Port < 1 || out.Port > 65535 {
		return SaveProfileInput{}, fmt.Errorf("%w: port must be between 1 and 65535", ErrValidation)
	}

	if out.Name == "" {
		out.Name = out.Host
	}
	if out.AuthMethod == "" {
		if out.PrivateKeyPath != "" {
			out.AuthMethod = AuthMethodPrivateKey
		} else {
			out.AuthMethod = AuthMethodSSHAgent
		}
	}
	if out.AuthMethod != AuthMethodPrivateKey && out.AuthMethod != AuthMethodSSHAgent {
		return SaveProfileInput{}, fmt.Errorf("%w: unsupported auth method %q", ErrValidation, out.AuthMethod)
	}
	if out.AuthMethod == AuthMethodPrivateKey && out.PrivateKeyPath == "" {
		return SaveProfileInput{}, fmt.Errorf("%w: privateKeyPath is required for private_key auth", ErrValidation)
	}
	if out.AuthMethod == AuthMethodSSHAgent && out.Passphrase != "" {
		return SaveProfileInput{}, fmt.Errorf("%w: passphrase is not supported for ssh_agent auth", ErrValidation)
	}

	out.Tags = normalizeTags(out.Tags)
	return out, nil
}

func normalizeTags(tags []string) []string {
	seen := make(map[string]struct{}, len(tags))
	result := make([]string, 0, len(tags))
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		if _, exists := seen[tag]; exists {
			continue
		}
		seen[tag] = struct{}{}
		result = append(result, tag)
	}
	return result
}
