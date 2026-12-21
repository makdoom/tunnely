package server

import "errors"

// AuthMethod identifies how SSHHub authenticates a Connection to a Server Profile.
type AuthMethod string

var (
	// ErrNotFound is returned when a Server Profile does not exist.
	ErrNotFound = errors.New("servers: server profile not found")
	// ErrValidation is returned when a Server Profile fails input validation.
	ErrValidation = errors.New("servers: validation failed")
)

const (
	AuthMethodPrivateKey AuthMethod = "private_key"
	AuthMethodSSHAgent   AuthMethod = "ssh_agent"
)

// ServerProfile is a saved configuration for reaching a remote Linux host.
type ServerProfile struct {
	ID                  string     `json:"id"`
	Name                string     `json:"name"`
	Host                string     `json:"host"`
	Port                int        `json:"port"`
	Username            string     `json:"username"`
	AuthMethod          AuthMethod `json:"authMethod"`
	PrivateKeyPath      string     `json:"privateKeyPath"`
	HasPassphrase       bool       `json:"hasPassphrase"`
	PassphraseSecretKey string     `json:"-"`
	Tags                []string   `json:"tags"`
	IsFavorite          bool       `json:"isFavorite"`
	CreatedAt           string     `json:"createdAt"`
	UpdatedAt           string     `json:"updatedAt"`
}

// SaveProfileInput carries fields for creating or updating a Server Profile.
type SaveProfileInput struct {
	Name            string     `json:"name"`
	Host            string     `json:"host"`
	Port            int        `json:"port"`
	Username        string     `json:"username"`
	AuthMethod      AuthMethod `json:"authMethod"`
	PrivateKeyPath  string     `json:"privateKeyPath"`
	Passphrase      string     `json:"passphrase"`
	ClearPassphrase bool       `json:"clearPassphrase"`
	Tags            []string   `json:"tags"`
	IsFavorite      bool       `json:"isFavorite"`
}

// ListFilter filters listed Server Profiles by tag and/or favorite status.
type ListFilter struct {
	Tag           string `json:"tag"`
	FavoritesOnly bool   `json:"favoritesOnly"`
}
