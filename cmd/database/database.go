// SPDX-License-Identifier: Apache-2.0

// Package database chooses and opens the database of the commands that work on
// the daemon's store.
package database

import (
	"context"
	"errors"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/postgres"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// Database is a SQLite file or a PostgreSQL database.
type Database struct {
	path string // SQLite
	url  string // PostgreSQL; it may hold a password, so never log it
	// location is what to call the database in logs.
	location string
}

// Choose returns the database for the values of --db-path and --database-url,
// which exclude each other. Without either it is the SQLite file at defaultPath.
func Choose(path, databaseURL, defaultPath string) (Database, error) {
	if databaseURL == "" {
		if path == "" {
			path = defaultPath
		}
		return Database{path: path, location: path}, nil
	}
	if path != "" {
		return Database{}, errors.New("--database-url (PYLON_DATABASE_URL) cannot be combined with --db-path or --db (PYLON_DB_PATH, PYLON_DB): choose one database")
	}
	location, err := postgres.Location(databaseURL)
	if err != nil {
		return Database{}, errors.New("--database-url: " + err.Error())
	}
	return Database{url: databaseURL, location: location}, nil
}

// String returns the path, or the server and database without the credentials.
func (d Database) String() string { return d.location }

// GoString keeps the credentials out of %#v too.
func (d Database) GoString() string { return d.location }

// Postgres reports whether it is a PostgreSQL database.
func (d Database) Postgres() bool { return d.url != "" }

// Open opens the database, bringing its schema up to date. It creates a SQLite
// file that doesn't exist, with its directory.
func (d Database) Open(ctx context.Context) (domain.Store, error) {
	if d.url != "" {
		return postgres.Open(ctx, d.url)
	}
	return sqlite.Open(ctx, d.path)
}

// ReconcileRestore changes the addresses in the database, which must exist, as
// plan says. If plan fails or changes nothing, the database stays as it is, also
// its schema.
func (d Database) ReconcileRestore(ctx context.Context, plan domain.PlanRestore) error {
	if d.url != "" {
		return postgres.ReconcileRestore(ctx, d.url, plan)
	}
	return sqlite.ReconcileRestore(ctx, d.path, plan)
}

// OpenExisting is Open for a SQLite file that must exist already.
func (d Database) OpenExisting(ctx context.Context) (domain.Store, error) {
	if d.url != "" {
		return postgres.Open(ctx, d.url)
	}
	return sqlite.OpenExisting(ctx, d.path)
}
