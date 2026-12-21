package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const profileColumns = `
	id, name, host, port, username, auth_method,
	private_key_path, passphrase_secret_key, tags_json,
	is_favorite, created_at, updated_at
`

// Repository persists Server Profiles in SQLite.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs a SQLite-backed Repository.
func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// Create inserts a new server profile row
func (r *Repository) Create(profile ServerProfile) error {
	tagsJSON, err := json.Marshal(nonNilTags(profile.Tags))
	if err != nil {
		return fmt.Errorf("servers: marshal tags: %w", err)
	}

	_, err = r.db.Exec(`
		INSERT INTO server_profiles (`+profileColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		profile.ID,
		profile.Name,
		profile.Host,
		profile.Port,
		profile.Username,
		string(profile.AuthMethod),
		profile.PrivateKeyPath,
		profile.PassphraseSecretKey,
		string(tagsJSON),
		boolToInt(profile.IsFavorite),
		profile.CreatedAt,
		profile.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("servers: insert profile: %w", err)
	}

	return nil
}

// Get fetches a single Server Profile by ID.
func (r *Repository) Get(id string) (ServerProfile, error) {
	row := r.db.QueryRow(
		`SELECT `+profileColumns+`
		FROM server_profiles
		WHERE id = ?;`,
		id,
	)
	return scanProfile(row)
}

// List returns Server Profiles matching filter, ordered with favorites first, then by name.
func (r *Repository) List(filter ListFilter) ([]ServerProfile, error) {
	query := `SELECT ` + profileColumns + `FROM server_profiles`
	if filter.FavoritesOnly {
		query += " WHERE is_favorite = 1"
	}
	query += " ORDER BY is_favorite DESC, name COLLATE NOCASE ASC, created_at ASC;"

	rows, err := r.db.Query(query)
	if err != nil {
		return nil, fmt.Errorf("servers: list profiles: %w", err)
	}
	defer func() { _ = rows.Close() }()

	tagFilter := strings.TrimSpace(filter.Tag)
	profiles := make([]ServerProfile, 0)
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		if tagFilter != "" && !slices.Contains(p.Tags, tagFilter) {
			continue
		}
		profiles = append(profiles, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("servers: iterate profiles: %w", err)
	}
	return profiles, nil
}

// Update replaces mutable fields of an existing Server Profile row.
func (r *Repository) Update(profile ServerProfile) error {
	tagsJSON, err := json.Marshal(nonNilTags(profile.Tags))
	if err != nil {
		return fmt.Errorf("servers: marshal tags: %w", err)
	}

	return r.execExpectingRow(
		"update",
		`UPDATE server_profiles
		SET name = ?, host = ?, port = ?, username = ?, auth_method = ?,
			private_key_path = ?, passphrase_secret_key = ?, tags_json = ?,
			is_favorite = ?, updated_at = ?
		WHERE id = ?;`,
		profile.Name,
		profile.Host,
		profile.Port,
		profile.Username,
		string(profile.AuthMethod),
		profile.PrivateKeyPath,
		profile.PassphraseSecretKey,
		string(tagsJSON),
		boolToInt(profile.IsFavorite),
		profile.UpdatedAt,
		profile.ID,
	)
}

// Delete removes a Server Profile row by ID.
func (r *Repository) Delete(id string) error {
	return r.execExpectingRow("delete", "DELETE FROM server_profiles WHERE id = ?;", id)
}

func (r *Repository) execExpectingRow(op, query string, args ...any) error {
	res, err := r.db.Exec(query, args...)
	if err != nil {
		return fmt.Errorf("servers: %s profile: %w", op, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("servers: %s rows affected: %w", op, err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProfile(s rowScanner) (ServerProfile, error) {
	var p ServerProfile
	var authMethod string
	var tagsJSON string
	var isFav int

	err := s.Scan(
		&p.ID,
		&p.Name,
		&p.Host,
		&p.Port,
		&p.Username,
		&authMethod,
		&p.PrivateKeyPath,
		&p.PassphraseSecretKey,
		&tagsJSON,
		&isFav,
		&p.CreatedAt,
		&p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ServerProfile{}, ErrNotFound
		}
		return ServerProfile{}, fmt.Errorf("servers: scan profile: %w", err)
	}

	p.AuthMethod = AuthMethod(authMethod)
	p.IsFavorite = isFav != 0
	p.HasPassphrase = p.PassphraseSecretKey != ""
	if err := json.Unmarshal([]byte(tagsJSON), &p.Tags); err != nil {
		return ServerProfile{}, fmt.Errorf("servers: unmarshal tags: %w", err)
	}
	p.Tags = nonNilTags(p.Tags)
	return p, nil
}

func nonNilTags(tags []string) []string {
	if tags == nil {
		return []string{}
	}
	return tags
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
