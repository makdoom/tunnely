package hostkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Option configures a HostKeyVerifier.
type Option func(*HostKeyVerifier)

// WithKnownHostsPath sets the read-only known_hosts file path used for hints.
// Passing an empty string disables known_hosts hint lookups.
func WithKnownHostsPath(path string) Option {
	return func(v *HostKeyVerifier) {
		v.knownHostsPath = strings.TrimSpace(path)
	}
}

// HostKeyVerifier verifies SSH server host keys against SQLite Trusted Host Keys
// and requests explicit user approval for unknown keys.
type HostKeyVerifier struct {
	store          *HostKeyStore
	approve        ApproveFunc
	knownHostsPath string
	now            func() time.Time
}

// NewVerifier constructs a HostKeyVerifier backed by store and approve.
func NewVerifier(store *HostKeyStore, approve ApproveFunc, opts ...Option) *HostKeyVerifier {
	defaultKnownHosts := ""
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		defaultKnownHosts = filepath.Join(home, ".ssh", "known_hosts")
	}
	v := &HostKeyVerifier{
		store:          store,
		approve:        approve,
		knownHostsPath: defaultKnownHosts,
		now:            func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v
}

// Callback returns an ssh.HostKeyCallback bound to the given host and port.
func (v *HostKeyVerifier) Callback(host string, port int) ssh.HostKeyCallback {
	return v.CallbackContext(context.Background(), host, port)
}

// CallbackContext returns an ssh.HostKeyCallback bound to ctx, host, and port.
func (v *HostKeyVerifier) CallbackContext(ctx context.Context, host string, port int) ssh.HostKeyCallback {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	return func(_ string, remote net.Addr, key ssh.PublicKey) error {
		if cleanHost == "" || port <= 0 {
			return fmt.Errorf("%w: host and positive port are required", ErrValidation)
		}
		if key == nil {
			return fmt.Errorf("%w: server presented nil public key", ErrValidation)
		}
		presentedBytes := key.Marshal()
		presentedFP := ssh.FingerprintSHA256(key)
		keyType := key.Type()

		existing, err := v.store.Get(cleanHost, port, keyType)
		if err == nil {
			if bytes.Equal(existing.PublicKey, presentedBytes) {
				_ = v.store.TouchLastSeen(existing.ID, v.now().Format(time.RFC3339Nano))
				return nil
			}
			return fmt.Errorf("%w: %s:%d (%s) expected %s, got %s",
				ErrHostKeyMismatch, cleanHost, port, keyType, existing.FingerprintSHA256, presentedFP)
		}
		if !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("hostkeys: lookup trusted host key: %w", err)
		}

		if v.approve == nil {
			return fmt.Errorf("%w: no approval callback configured", ErrHostKeyRejected)
		}

		var remoteAddr string
		if remote != nil {
			remoteAddr = remote.String()
		}
		approved, err := v.approve(ctx, VerificationRequest{
			Host:              cleanHost,
			Port:              port,
			RemoteAddr:        remoteAddr,
			KeyType:           keyType,
			FingerprintSHA256: presentedFP,
			KnownHostsHint:    v.lookupKnownHostsHint(cleanHost, port, remote, key),
		})
		if err != nil {
			return fmt.Errorf("hostkeys: approval prompt failed: %w", err)
		}
		if !approved {
			return ErrHostKeyRejected
		}

		if _, err := v.store.Trust(TrustedHostKey{
			Host:              cleanHost,
			Port:              port,
			KeyType:           keyType,
			FingerprintSHA256: presentedFP,
			PublicKey:         presentedBytes,
		}); err != nil {
			return fmt.Errorf("hostkeys: persist trusted host key: %w", err)
		}
		return nil
	}
}

func (v *HostKeyVerifier) lookupKnownHostsHint(host string, port int, remote net.Addr, key ssh.PublicKey) KnownHostsHint {
	if v.knownHostsPath == "" || host == "" || port <= 0 {
		return KnownHostsHintNone
	}
	cb, err := knownhosts.New(v.knownHostsPath)
	if err != nil {
		return KnownHostsHintNone
	}
	if remote == nil {
		remote = &net.TCPAddr{IP: net.IPv4zero, Port: port}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	err = cb(addr, remote, key)
	if err == nil {
		return KnownHostsHintMatches
	}
	var keyErr *knownhosts.KeyError
	if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
		return KnownHostsHintMismatch
	}
	return KnownHostsHintNone
}
