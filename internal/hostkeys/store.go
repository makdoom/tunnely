package hostkeys

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const hostKeyColumns = `id, host, port, key_type, fingerprint_sha256, public_key, trusted_at, last_seen_at`

// HostKeyStore persists Trusted Host Keys in SQLite.
type HostKeyStore struct {
	db  *sql.DB
	now func() time.Time
}

// NewHostKeyStore constructs a SQLite-backed HostKeyStore.
func NewHostKeyStore(db *sql.DB) *HostKeyStore {
	return &HostKeyStore{
		db:  db,
		now: func() time.Time { return time.Now().UTC() },
	}
}

// Get fetches the Trusted Host Key for (host, port, keyType).
func (s *HostKeyStore) Get(host string, port int, keyType string) (TrustedHostKey, error) {
	row := s.db.QueryRow(
		`SELECT `+hostKeyColumns+`
		FROM trusted_host_keys
		WHERE host = ? AND port = ? AND key_type = ?;`,
		strings.ToLower(strings.TrimSpace(host)),
		port,
		strings.TrimSpace(keyType),
	)
	return scanHostKey(row)
}

// Trust inserts a new Trusted Host Key into SQLite.
func (s *HostKeyStore) Trust(key TrustedHostKey) (TrustedHostKey, error) {
	key.Host = strings.ToLower(strings.TrimSpace(key.Host))
	key.KeyType = strings.TrimSpace(key.KeyType)
	key.FingerprintSHA256 = strings.TrimSpace(key.FingerprintSHA256)

	if key.Host == "" || key.Port <= 0 || key.KeyType == "" || len(key.PublicKey) == 0 {
		return TrustedHostKey{}, fmt.Errorf("%w: host, port, key type, and public key are required", ErrValidation)
	}

	if key.ID == "" {
		key.ID = uuid.NewString()
	}
	now := s.now().Format(time.RFC3339Nano)
	if key.TrustedAt == "" {
		key.TrustedAt = now
	}
	if key.LastSeenAt == "" {
		key.LastSeenAt = now
	}

	_, err := s.db.Exec(
		`INSERT INTO trusted_host_keys (`+hostKeyColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?);`,
		key.ID,
		key.Host,
		key.Port,
		key.KeyType,
		key.FingerprintSHA256,
		key.PublicKey,
		key.TrustedAt,
		key.LastSeenAt,
	)
	if err != nil {
		return TrustedHostKey{}, fmt.Errorf("hostkeys: insert trusted host key: %w", err)
	}
	return key, nil
}

// List returns all Trusted Host Keys ordered by host, port, and key type.
func (s *HostKeyStore) List() ([]TrustedHostKey, error) {
	rows, err := s.db.Query(
		`SELECT ` + hostKeyColumns + `
		FROM trusted_host_keys
		ORDER BY host COLLATE NOCASE ASC, port ASC, key_type ASC;`,
	)
	if err != nil {
		return nil, fmt.Errorf("hostkeys: list trusted host keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	keys := make([]TrustedHostKey, 0)
	for rows.Next() {
		k, err := scanHostKey(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("hostkeys: iterate trusted host keys: %w", err)
	}
	return keys, nil
}

// TouchLastSeen updates last_seen_at for the given Trusted Host Key ID.
func (s *HostKeyStore) TouchLastSeen(id, seenAt string) error {
	if strings.TrimSpace(id) == "" {
		return ErrNotFound
	}
	if strings.TrimSpace(seenAt) == "" {
		seenAt = s.now().Format(time.RFC3339Nano)
	}
	return s.execExpectingRow(
		"update last_seen_at",
		`UPDATE trusted_host_keys SET last_seen_at = ? WHERE id = ?;`,
		seenAt,
		id,
	)
}

// Delete removes a Trusted Host Key by ID.
func (s *HostKeyStore) Delete(id string) error {
	if strings.TrimSpace(id) == "" {
		return ErrNotFound
	}
	return s.execExpectingRow("delete", `DELETE FROM trusted_host_keys WHERE id = ?;`, id)
}

func (s *HostKeyStore) execExpectingRow(op, query string, args ...any) error {
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return fmt.Errorf("hostkeys: %s trusted host key: %w", op, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("hostkeys: %s rows affected: %w", op, err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanHostKey(s rowScanner) (TrustedHostKey, error) {
	var k TrustedHostKey
	err := s.Scan(
		&k.ID,
		&k.Host,
		&k.Port,
		&k.KeyType,
		&k.FingerprintSHA256,
		&k.PublicKey,
		&k.TrustedAt,
		&k.LastSeenAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TrustedHostKey{}, ErrNotFound
		}
		return TrustedHostKey{}, fmt.Errorf("hostkeys: scan trusted host key: %w", err)
	}
	return k, nil
}
