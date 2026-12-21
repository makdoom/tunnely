package sshconfig

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/makdoom/tunnely/internal/server"
)

// Service previews ~/.ssh/config entries and imports selected entries as Server Profiles.
type Service struct {
	servers *server.Service
	homeDir string
}

// NewService constructs an SSH config import Service.
// If homeDir is empty, os.UserHomeDir() is used when needed.
func NewService(serverSvc *server.Service, homeDir string) *Service {
	return &Service{
		servers: serverSvc,
		homeDir: homeDir,
	}
}

// Preview reads and parses ~/.ssh/config without modifying it.
func (s *Service) Preview() ([]ImportEntry, error) {
	home, err := s.resolveHomeDir()
	if err != nil {
		return nil, fmt.Errorf("sshconfig: resolve home dir: %w", err)
	}
	cfgPath := filepath.Join(home, ".ssh", "config")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("sshconfig: read config: %w", err)
	}
	return Parse(string(data), home), nil
}

// Import persists selected ImportEntry values as Server Profiles without modifying any SSH config file.
func (s *Service) Import(entries []ImportEntry) ([]server.ServerProfile, error) {
	created := make([]server.ServerProfile, 0, len(entries))
	for _, entry := range entries {
		if !entry.Importable {
			continue
		}
		authMethod := server.AuthMethodSSHAgent
		if entry.IdentityFile != "" {
			authMethod = server.AuthMethodPrivateKey
		}
		profile, err := s.servers.Create(server.SaveProfileInput{
			Name:           entry.Name,
			Host:           entry.Host,
			Port:           entry.Port,
			Username:       entry.Username,
			AuthMethod:     authMethod,
			PrivateKeyPath: entry.IdentityFile,
		})
		if err != nil {
			return created, fmt.Errorf("sshconfig: import %q: %w", entry.Name, err)
		}
		created = append(created, profile)
	}
	return created, nil
}

func (s *Service) resolveHomeDir() (string, error) {
	if s.homeDir != "" {
		return s.homeDir, nil
	}
	return os.UserHomeDir()
}
