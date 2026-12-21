package storage

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store manages the local SQLite database and schema migrations.
type Store struct {
	db        *sql.DB
	closeOnce sync.Once
	closeErr  error
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("storage: database path must not be empty")
	}

	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("storage: create db directory: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("storage: failed to open database: %w", err)
	}

	// Serialize all operations through a single connection to prevent SQLITE_BUSY
	// across concurrent goroutines.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	}

	for _, stmt := range pragmas {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("storage: apply %q: %w", stmt, err)
		}
	}

	s := &Store{db: db}
	if err := s.Migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return s, nil

}

// DB returns the underlying *sql.DB handle.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Close checkpoints the WAL and closes the underlying SQLite database.
// It is safe to call multiple times.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
			log.Printf("storage: wal checkpoint on close: %v", err)
		}
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// Migrate applies any unapplied embedded SQL migrations in lexical order.
func (s *Store) Migrate() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL DEFAULT (datetime('now'))
		);
	`); err != nil {
		return fmt.Errorf("storage: create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("storage: read migrations dir: %w", err)
	}

	// Sort the files lexicographically
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}

		version := entry.Name()
		if applied, err := s.isMigrationApplied(version); err != nil {
			return err
		} else if applied {
			continue
		}

		// Read sql migration file
		raw, err := migrationsFS.ReadFile("migrations/" + version)
		if err != nil {
			return fmt.Errorf("storage: read migration %s: %w", version, err)
		}

		if err := s.applyMigration(version, string(raw)); err != nil {
			return err
		}
	}

	log.Println("Storage migrations applied successfully")
	return nil
}

func (s *Store) applyMigration(version, sql string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("storage: begin migration %s: %w", version, err)
	}

	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(sql); err != nil {
		return fmt.Errorf("storage: execute migration %s: %w", version, err)
	}

	if _, err := tx.Exec("INSERT INTO schema_migrations (version) VALUES (?);", version); err != nil {
		return fmt.Errorf("storage: record migration %s: %w", version, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit migration %s: %w", version, err)
	}

	return nil
}

func (s *Store) isMigrationApplied(version string) (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, version).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("storage: check migration %s: %w", version, err)
	}

	return count > 0, nil
}
