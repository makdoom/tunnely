package connections

import (
	"context"
	"errors"

	"github.com/makdoom/tunnely/internal/server"
	"golang.org/x/crypto/ssh"
)

var (
	// ErrValidation is returned when ConnectionManager inputs or configuration are invalid.
	ErrValidation = errors.New("connections: validation failed")
	// ErrUnsupportedAuthMethod is returned when a profile uses an unknown auth method.
	ErrUnsupportedAuthMethod = errors.New("connections: unsupported auth method")
	// ErrAgentUnavailable is returned when SSH_AUTH_SOCK is unset or cannot be dialed.
	ErrAgentUnavailable = errors.New("connections: ssh agent unavailable")
	// ErrManagerClosed is returned when operations are attempted on a closed ConnectionManager.
	ErrManagerClosed = errors.New("connections: manager is closed")
	// ErrDisconnected is returned when a Connection closes before an operation completes.
	ErrDisconnected = errors.New("connections: connection closed")
)

// State represents the lifecycle state of a Connection.
type State string

const (
	StateDisconnected State = "disconnected"
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateError        State = "error"
)

// ConnectionStatus is a snapshot of a Server Profile's Connection state.
type ConnectionStatus struct {
	ProfileID      string `json:"profileId"`
	State          State  `json:"state"`
	ActiveChannels int    `json:"activeChannels"`
	ConnectedAt    string `json:"connectedAt,omitempty"`
	LastError      string `json:"lastError,omitempty"`
}

// ProfileGetter resolves a Server Profile by ID.
type ProfileGetter interface {
	Get(id string) (server.ServerProfile, error)
}

// HostKeyCallbackProvider supplies an ssh.HostKeyCallback for a target host and port.
type HostKeyCallbackProvider interface {
	CallbackContext(ctx context.Context, host string, port int) ssh.HostKeyCallback
}

// StateHandler is invoked when a Connection's status changes.
type StateHandler func(ConnectionStatus)
