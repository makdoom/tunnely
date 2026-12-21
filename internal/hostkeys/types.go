package hostkeys

import (
	"context"
	"errors"
)

var (
	// ErrNotFound is returned when a Trusted Host Key is not in the store.
	ErrNotFound = errors.New("hostkeys: trusted host key not found")
	// ErrValidation is returned when a Trusted Host Key input fails validation.
	ErrValidation = errors.New("hostkeys: validation failed")
	// ErrHostKeyMismatch is returned when a server presents a different public key
	// than the previously Trusted Host Key for the same host, port, and key type.
	ErrHostKeyMismatch = errors.New("hostkeys: host key mismatch")
	// ErrHostKeyRejected is returned when the user declines to trust an unknown host key.
	ErrHostKeyRejected = errors.New("hostkeys: host key rejected by user")
)

// KnownHostsHint describes whether a presented host key matches an entry in
// the user's read-only ~/.ssh/known_hosts file.
type KnownHostsHint string

const (
	KnownHostsHintNone     KnownHostsHint = "none"
	KnownHostsHintMatches  KnownHostsHint = "matches"
	KnownHostsHintMismatch KnownHostsHint = "mismatch"
)

// TrustedHostKey represents a server's public key explicitly approved by the user.
type TrustedHostKey struct {
	ID                string `json:"id"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	KeyType           string `json:"keyType"`
	FingerprintSHA256 string `json:"fingerprintSha256"`
	PublicKey         []byte `json:"publicKey"`
	TrustedAt         string `json:"trustedAt"`
	LastSeenAt        string `json:"lastSeenAt"`
}

// VerificationRequest is passed to the approval callback when an unknown host key is seen.
type VerificationRequest struct {
	Host              string         `json:"host"`
	Port              int            `json:"port"`
	RemoteAddr        string         `json:"remoteAddr"`
	KeyType           string         `json:"keyType"`
	FingerprintSHA256 string         `json:"fingerprintSha256"`
	KnownHostsHint    KnownHostsHint `json:"knownHostsHint"`
}

// ApproveFunc prompts the user to approve or reject an unknown host key.
type ApproveFunc func(ctx context.Context, req VerificationRequest) (bool, error)
