package connections

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/makdoom/tunnely/internal/security"
	"github.com/makdoom/tunnely/internal/server"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	defaultConnectTimeout    = 10 * time.Second
	defaultKeepaliveInterval = 30 * time.Second
	defaultKeepaliveMaxMiss  = 3
	defaultIdleTimeout       = 5 * time.Minute
)

var errKeepaliveTimeout = errors.New("connections: keepalive timeout")

// Option configures a ConnectionManager.
type Option func(*ConnectionManager)

// WithConnectTimeout overrides the SSH dial/handshake timeout (default 10s).
func WithConnectTimeout(d time.Duration) Option {
	return func(m *ConnectionManager) {
		if d > 0 {
			m.connectTimeout = d
		}
	}
}

// WithKeepaliveInterval overrides the keepalive probe interval (default 30s).
func WithKeepaliveInterval(d time.Duration) Option {
	return func(m *ConnectionManager) {
		if d > 0 {
			m.keepaliveInterval = d
		}
	}
}

// WithKeepaliveMaxMissed overrides how many missed keepalive replies trigger disconnect (default 3).
func WithKeepaliveMaxMissed(n int) Option {
	return func(m *ConnectionManager) {
		if n > 0 {
			m.keepaliveMaxMiss = n
		}
	}
}

// WithIdleTimeout overrides how long an idle Connection stays open with zero active channels (default 5m).
func WithIdleTimeout(d time.Duration) Option {
	return func(m *ConnectionManager) {
		if d > 0 {
			m.idleTimeout = d
		}
	}
}

// WithStateHandler registers a callback invoked whenever a Connection's status changes.
func WithStateHandler(fn StateHandler) Option {
	return func(m *ConnectionManager) {
		m.onStateChange = fn
	}
}

// ConnectionManager establishes and multiplexes SSH Connections per Server Profile.
type ConnectionManager struct {
	profiles ProfileGetter
	secrets  security.SecretStore
	hostKeys HostKeyCallbackProvider

	connectTimeout    time.Duration
	keepaliveInterval time.Duration
	keepaliveMaxMiss  int
	idleTimeout       time.Duration
	onStateChange     StateHandler
	now               func() time.Time

	mu      sync.Mutex
	closed  bool
	entries map[string]*managedConn
}

type managedConn struct {
	profileID  string
	mu         sync.Mutex // serializes Connect attempts for this profile
	state      State
	client     *ssh.Client
	active     int
	connAt     string
	lastErr    string
	dialCancel context.CancelFunc
	cancel     context.CancelFunc
	idleTimer  *time.Timer
	generation uint64
}

// Lease represents an active channel holder (Terminal Session or Command Execution)
// keeping a Connection from being closed by the idle timeout.
type Lease struct {
	mgr        *ConnectionManager
	entry      *managedConn
	client     *ssh.Client
	generation uint64
	once       sync.Once
}

// Client returns the underlying multiplexed *ssh.Client for this Lease.
func (l *Lease) Client() *ssh.Client {
	return l.client
}

// Release decrements the active channel count on the Connection. Calling Release
// multiple times is safe and idempotent.
func (l *Lease) Release() {
	l.once.Do(func() {
		l.mgr.releaseLease(l.entry, l.generation)
	})
}

// NewConnectionManager constructs a ConnectionManager.
func NewConnectionManager(profiles ProfileGetter, secrets security.SecretStore, hostKeys HostKeyCallbackProvider, opts ...Option) *ConnectionManager {
	m := &ConnectionManager{
		profiles:          profiles,
		secrets:           secrets,
		hostKeys:          hostKeys,
		connectTimeout:    defaultConnectTimeout,
		keepaliveInterval: defaultKeepaliveInterval,
		keepaliveMaxMiss:  defaultKeepaliveMaxMiss,
		idleTimeout:       defaultIdleTimeout,
		now:               func() time.Time { return time.Now().UTC() },
		entries:           make(map[string]*managedConn),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

// Connect establishes (or reuses) a live Connection for profileID.
func (m *ConnectionManager) Connect(ctx context.Context, profileID string) error {
	_, _, err := m.ensureConnected(ctx, profileID)
	return err
}

// Acquire ensures a live Connection for profileID and returns a Lease that tracks
// an active channel until Release is called.
func (m *ConnectionManager) Acquire(ctx context.Context, profileID string) (*Lease, error) {
	entry, client, err := m.ensureConnected(ctx, profileID)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrManagerClosed
	}
	if entry.state != StateConnected || entry.client != client {
		m.mu.Unlock()
		return nil, ErrDisconnected
	}
	gen := entry.generation
	entry.active++
	if entry.idleTimer != nil {
		entry.idleTimer.Stop()
		entry.idleTimer = nil
	}
	st := m.snapshotLocked(entry)
	m.mu.Unlock()

	m.emitState(st)
	return &Lease{
		mgr:        m,
		entry:      entry,
		client:     client,
		generation: gen,
	}, nil
}

// Disconnect closes the active Connection or cancels an in-flight Connect for profileID.
func (m *ConnectionManager) Disconnect(profileID string) error {
	if strings.TrimSpace(profileID) == "" {
		return fmt.Errorf("%w: server profile id must not be empty", ErrValidation)
	}

	m.mu.Lock()
	entry, ok := m.entries[profileID]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	if entry.dialCancel != nil {
		entry.dialCancel()
	}
	client := m.teardownLocked(entry, StateDisconnected, "")
	st := m.snapshotLocked(entry)
	m.mu.Unlock()

	if client != nil {
		_ = client.Close()
	}
	m.emitState(st)
	return nil
}

// Status returns the current ConnectionStatus for profileID.
func (m *ConnectionManager) Status(profileID string) ConnectionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[profileID]
	if !ok {
		return ConnectionStatus{
			ProfileID: profileID,
			State:     StateDisconnected,
		}
	}
	return m.snapshotLocked(entry)
}

// ListStatuses returns snapshots for all tracked Server Profiles.
func (m *ConnectionManager) ListStatuses() []ConnectionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ConnectionStatus, 0, len(m.entries))
	for _, entry := range m.entries {
		out = append(out, m.snapshotLocked(entry))
	}
	return out
}

// Close disconnects all active Connections and prevents new Connections.
func (m *ConnectionManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	var toClose []*ssh.Client
	for _, entry := range m.entries {
		if entry.dialCancel != nil {
			entry.dialCancel()
		}
		if c := m.teardownLocked(entry, StateDisconnected, ""); c != nil {
			toClose = append(toClose, c)
		}
	}
	m.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return nil
}

func (m *ConnectionManager) ensureConnected(ctx context.Context, profileID string) (*managedConn, *ssh.Client, error) {
	if strings.TrimSpace(profileID) == "" {
		return nil, nil, fmt.Errorf("%w: server profile id must not be empty", ErrValidation)
	}
	if m.hostKeys == nil {
		return nil, nil, fmt.Errorf("%w: host key verifier is required", ErrValidation)
	}

	entry, err := m.getOrCreateEntry(profileID)
	if err != nil {
		return nil, nil, err
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()

	dialCtx, dialCancel := context.WithTimeout(ctx, m.connectTimeout)
	defer dialCancel()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, ErrManagerClosed
	}
	if entry.state == StateConnected && entry.client != nil {
		client := entry.client
		m.mu.Unlock()
		return entry, client, nil
	}
	entry.state = StateConnecting
	entry.lastErr = ""
	entry.dialCancel = dialCancel
	st := m.snapshotLocked(entry)
	m.mu.Unlock()
	m.emitState(st)

	defer func() {
		m.mu.Lock()
		entry.dialCancel = nil
		m.mu.Unlock()
	}()

	profile, err := m.profiles.Get(profileID)
	if err != nil {
		m.setErrorState(entry, err)
		return nil, nil, err
	}

	authMethods, cleanupAuth, err := m.buildAuthMethods(profile)
	if err != nil {
		m.setErrorState(entry, err)
		return nil, nil, err
	}
	defer cleanupAuth()

	sshCfg := &ssh.ClientConfig{
		User:            profile.Username,
		Auth:            authMethods,
		HostKeyCallback: m.hostKeys.CallbackContext(dialCtx, profile.Host, profile.Port),
		Timeout:         m.connectTimeout,
	}

	addr := net.JoinHostPort(profile.Host, strconv.Itoa(profile.Port))
	client, err := dialSSHContext(dialCtx, "tcp", addr, sshCfg)
	if err != nil {
		// If Disconnect cancelled the dial, keep StateDisconnected rather than StateError.
		m.mu.Lock()
		wasDisconnected := entry.state == StateDisconnected
		m.mu.Unlock()
		if !wasDisconnected {
			m.setErrorState(entry, err)
		}
		return nil, nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = client.Close()
		return nil, nil, ErrManagerClosed
	}
	if entry.state == StateDisconnected && dialCtx.Err() != nil {
		m.mu.Unlock()
		_ = client.Close()
		return nil, nil, ErrDisconnected
	}
	entry.generation++
	gen := entry.generation
	entry.client = client
	entry.state = StateConnected
	entry.active = 0
	entry.connAt = m.now().Format(time.RFC3339Nano)
	entry.lastErr = ""
	loopCtx, loopCancel := context.WithCancel(context.Background())
	entry.cancel = loopCancel
	m.scheduleIdleTimerLocked(entry, client, gen)
	st = m.snapshotLocked(entry)
	m.mu.Unlock()

	m.emitState(st)
	go m.watchConnection(loopCtx, entry, client, gen)

	return entry, client, nil
}

func (m *ConnectionManager) getOrCreateEntry(profileID string) (*managedConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrManagerClosed
	}
	entry, ok := m.entries[profileID]
	if !ok {
		entry = &managedConn{
			profileID: profileID,
			state:     StateDisconnected,
		}
		m.entries[profileID] = entry
	}
	return entry, nil
}

func (m *ConnectionManager) setErrorState(entry *managedConn, err error) {
	m.mu.Lock()
	entry.state = StateError
	entry.lastErr = err.Error()
	st := m.snapshotLocked(entry)
	m.mu.Unlock()
	m.emitState(st)
}

func (m *ConnectionManager) teardownLocked(entry *managedConn, nextState State, lastErr string) *ssh.Client {
	if entry.cancel != nil {
		entry.cancel()
		entry.cancel = nil
	}
	if entry.idleTimer != nil {
		entry.idleTimer.Stop()
		entry.idleTimer = nil
	}
	client := entry.client
	entry.client = nil
	entry.state = nextState
	entry.active = 0
	entry.connAt = ""
	entry.lastErr = lastErr
	entry.generation++
	return client
}

func (m *ConnectionManager) snapshotLocked(entry *managedConn) ConnectionStatus {
	return ConnectionStatus{
		ProfileID:      entry.profileID,
		State:          entry.state,
		ActiveChannels: entry.active,
		ConnectedAt:    entry.connAt,
		LastError:      entry.lastErr,
	}
}

func (m *ConnectionManager) emitState(st ConnectionStatus) {
	if m.onStateChange != nil {
		m.onStateChange(st)
	}
}

func (m *ConnectionManager) releaseLease(entry *managedConn, gen uint64) {
	m.mu.Lock()
	if m.closed || entry.generation != gen || entry.state != StateConnected {
		m.mu.Unlock()
		return
	}
	if entry.active > 0 {
		entry.active--
	}
	if entry.active == 0 {
		m.scheduleIdleTimerLocked(entry, entry.client, gen)
	}
	st := m.snapshotLocked(entry)
	m.mu.Unlock()
	m.emitState(st)
}

func (m *ConnectionManager) scheduleIdleTimerLocked(entry *managedConn, client *ssh.Client, gen uint64) {
	if entry.idleTimer != nil {
		entry.idleTimer.Stop()
		entry.idleTimer = nil
	}
	if m.idleTimeout <= 0 || entry.active > 0 || entry.state != StateConnected {
		return
	}
	entry.idleTimer = time.AfterFunc(m.idleTimeout, func() {
		m.disconnectIfActive(entry, client, gen, "", true)
	})
}

func (m *ConnectionManager) watchConnection(ctx context.Context, entry *managedConn, client *ssh.Client, gen uint64) {
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Wait()
	}()

	ticker := time.NewTicker(m.keepaliveInterval)
	defer ticker.Stop()

	missed := 0
	// Keep probe wait slightly under keepaliveInterval so ticks fire on cadence.
	probeTimeout := m.keepaliveInterval - m.keepaliveInterval/10
	if probeTimeout <= 0 {
		probeTimeout = m.keepaliveInterval
	}

	for {
		select {
		case <-ctx.Done():
			return
		case err := <-errCh:
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			m.disconnectIfActive(entry, client, gen, errMsg, false)
			return
		case <-ticker.C:
			if m.sendKeepalive(ctx, client, probeTimeout) {
				missed = 0
				continue
			}
			missed++
			if missed >= m.keepaliveMaxMiss {
				m.disconnectIfActive(entry, client, gen, errKeepaliveTimeout.Error(), false)
				return
			}
		}
	}
}

func (m *ConnectionManager) sendKeepalive(ctx context.Context, client *ssh.Client, timeout time.Duration) bool {
	resCh := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		resCh <- err
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return true
	case err := <-resCh:
		return err == nil
	case <-timer.C:
		return false
	}
}

func (m *ConnectionManager) disconnectIfActive(entry *managedConn, client *ssh.Client, gen uint64, lastErr string, requireIdle bool) {
	m.mu.Lock()
	if m.closed || entry.generation != gen || entry.client != client || entry.state != StateConnected {
		m.mu.Unlock()
		return
	}
	if requireIdle && entry.active > 0 {
		m.mu.Unlock()
		return
	}
	c := m.teardownLocked(entry, StateDisconnected, lastErr)
	st := m.snapshotLocked(entry)
	m.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	m.emitState(st)
}

func (m *ConnectionManager) buildAuthMethods(profile server.ServerProfile) ([]ssh.AuthMethod, func(), error) {
	noop := func() {}
	switch profile.AuthMethod {
	case server.AuthMethodPrivateKey:
		keyPath, err := expandHomePath(profile.PrivateKeyPath)
		if err != nil {
			return nil, noop, err
		}
		pemBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, noop, fmt.Errorf("connections: read private key %q: %w", keyPath, err)
		}
		var signer ssh.Signer
		if profile.HasPassphrase || profile.PassphraseSecretKey != "" {
			if profile.PassphraseSecretKey == "" {
				return nil, noop, fmt.Errorf("%w: passphrase secret key is missing", ErrValidation)
			}
			if m.secrets == nil {
				return nil, noop, fmt.Errorf("%w: secret store required for encrypted key", ErrValidation)
			}
			pass, err := m.secrets.Get(profile.PassphraseSecretKey)
			if err != nil {
				return nil, noop, fmt.Errorf("connections: read passphrase: %w", err)
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(pass))
			if err != nil {
				return nil, noop, fmt.Errorf("connections: parse encrypted private key: %w", err)
			}
		} else {
			signer, err = ssh.ParsePrivateKey(pemBytes)
			if err != nil {
				return nil, noop, fmt.Errorf("connections: parse private key: %w", err)
			}
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, noop, nil
	case server.AuthMethodSSHAgent:
		sockPath := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
		if sockPath == "" {
			return nil, noop, fmt.Errorf("%w: SSH_AUTH_SOCK is empty", ErrAgentUnavailable)
		}
		agentConn, err := net.DialTimeout("unix", sockPath, m.connectTimeout)
		if err != nil {
			return nil, noop, fmt.Errorf("%w: %v", ErrAgentUnavailable, err)
		}
		agentClient := agent.NewClient(agentConn)
		cleanup := func() { _ = agentConn.Close() }
		return []ssh.AuthMethod{ssh.PublicKeysCallback(agentClient.Signers)}, cleanup, nil
	default:
		return nil, noop, fmt.Errorf("%w: %q", ErrUnsupportedAuthMethod, profile.AuthMethod)
	}
}

func expandHomePath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("connections: resolve home dir: %w", err)
		}
		if trimmed == "~" {
			return home, nil
		}
		return filepath.Join(home, trimmed[2:]), nil
	}
	return trimmed, nil
}

func dialSSHContext(ctx context.Context, network, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("connections: dial %s: %w", addr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		_ = conn.Close()
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, os.ErrDeadlineExceeded) ||
			errors.Is(ctx.Err(), context.DeadlineExceeded) ||
			(errors.As(err, &netErr) && netErr.Timeout()) {
			return nil, fmt.Errorf("connections: ssh handshake timeout: %w", context.DeadlineExceeded)
		}
		return nil, fmt.Errorf("connections: ssh handshake: %w", err)
	}

	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}
