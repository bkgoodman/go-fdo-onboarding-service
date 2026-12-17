// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"crypto"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/sqlite"
)

// Trusted manufacturer keys: vouchers pushed to the voucher receiver can be
// required to come from one of these manufacturers (the voucher's
// ManufacturerKey) and/or be pushed by one of them (the FDOKeyAuth caller key).
// Keys are identified by their FDO fingerprint (did.FingerprintFDO, SHA-256),
// which does not depend on how the key is encoded in the voucher.

// TrustedKey is one trusted manufacturer/supplier key.
type TrustedKey struct {
	Fingerprint string    `json:"fingerprint"` // hex SHA-256 FDO fingerprint
	Name        string    `json:"name"`
	PublicKey   string    `json:"public_key"` // PEM (PUBLIC KEY)
	CreatedAt   time.Time `json:"created_at"`
}

// InitTrustedKeysTable creates the voucher_trusted_keys table.
func InitTrustedKeysTable(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS voucher_trusted_keys (
		fingerprint TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		public_key TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`)
	if err != nil {
		return fmt.Errorf("error creating voucher trusted keys table: %w", err)
	}
	return nil
}

// TrustedKeyStore manages trusted manufacturer keys in sqlite.
type TrustedKeyStore struct{ db *sql.DB }

// NewTrustedKeyStore returns a store on db (table created by InitTrustedKeysTable).
func NewTrustedKeyStore(db *sql.DB) *TrustedKeyStore { return &TrustedKeyStore{db: db} }

// ParsePublicKeyInput parses a public key given as PEM (PUBLIC KEY,
// CERTIFICATE, RSA PUBLIC KEY) or as a did:key URI.
func ParsePublicKeyInput(input string) (crypto.PublicKey, error) {
	input = strings.TrimSpace(input)
	if strings.HasPrefix(input, "did:key:") {
		return did.ParseDIDKey(input)
	}
	return did.LoadPublicKeyPEM([]byte(input))
}

// Add stores a key (PEM or did:key) under name and returns the stored entry.
func (s *TrustedKeyStore) Add(ctx context.Context, name, keyInput string) (*TrustedKey, error) {
	pub, err := ParsePublicKeyInput(keyInput)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	fp, err := did.FingerprintFDO(pub)
	if err != nil {
		return nil, fmt.Errorf("unsupported public key: %w", err)
	}
	pemBytes, err := did.ExportPublicKeyPEM(pub)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("name is required")
	}
	k := &TrustedKey{Fingerprint: hex.EncodeToString(fp), Name: strings.TrimSpace(name), PublicKey: string(pemBytes), CreatedAt: time.Now().UTC()}
	_, err = s.db.ExecContext(ctx, `INSERT INTO voucher_trusted_keys (fingerprint, name, public_key, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(fingerprint) DO UPDATE SET name = excluded.name`,
		k.Fingerprint, k.Name, k.PublicKey, k.CreatedAt.Unix())
	if err != nil {
		return nil, fmt.Errorf("error storing trusted key: %w", err)
	}
	return k, nil
}

// List returns all trusted keys, oldest first.
func (s *TrustedKeyStore) List(ctx context.Context) ([]TrustedKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT fingerprint, name, public_key, created_at FROM voucher_trusted_keys ORDER BY created_at, name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []TrustedKey
	for rows.Next() {
		var k TrustedKey
		var created int64
		if err := rows.Scan(&k.Fingerprint, &k.Name, &k.PublicKey, &created); err != nil {
			return nil, err
		}
		k.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, k)
	}
	return out, rows.Err()
}

// Delete removes a key by fingerprint; returns false if it was not present.
func (s *TrustedKeyStore) Delete(ctx context.Context, fingerprint string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM voucher_trusted_keys WHERE fingerprint = ?`, strings.ToLower(strings.TrimSpace(fingerprint)))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Lookup returns the trusted key with the given fingerprint, or nil.
func (s *TrustedKeyStore) Lookup(ctx context.Context, fingerprint string) (*TrustedKey, error) {
	var k TrustedKey
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT fingerprint, name, public_key, created_at FROM voucher_trusted_keys WHERE fingerprint = ?`, fingerprint).
		Scan(&k.Fingerprint, &k.Name, &k.PublicKey, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt = time.Unix(created, 0).UTC()
	return &k, nil
}

// LookupProtocolKey returns the trusted entry for an FDO-encoded key, or nil.
func (s *TrustedKeyStore) LookupProtocolKey(ctx context.Context, key protocol.PublicKey) (*TrustedKey, error) {
	fp, err := did.FingerprintProtocolKey(key)
	if err != nil {
		return nil, err
	}
	return s.Lookup(ctx, hex.EncodeToString(fp))
}

// handleTrustedKeyManagement runs the -list/-add/-delete-trusted-key commands.
func handleTrustedKeyManagement() error {
	ctx := context.Background()
	state, err := sqlite.Open(config.Database.Path, config.Database.Password)
	if err != nil {
		return fmt.Errorf("error opening database: %w", err)
	}
	defer func() { _ = state.Close() }()
	if err := InitTrustedKeysTable(state.DB()); err != nil {
		return err
	}
	store := NewTrustedKeyStore(state.DB())
	switch {
	case *addTrustedKey != "":
		name, src, ok := strings.Cut(*addTrustedKey, "=")
		if !ok {
			return fmt.Errorf("-add-trusted-key wants '<name>=<PEM file or did:key:...>'")
		}
		input := src
		if !strings.HasPrefix(src, "did:key:") {
			b, err := os.ReadFile(src) //nolint:gosec // operator-supplied key file
			if err != nil {
				return err
			}
			input = string(b)
		}
		k, err := store.Add(ctx, name, input)
		if err != nil {
			return err
		}
		fmt.Printf("Trusted key added: %s  %s\n", k.Fingerprint, k.Name)
	case *deleteTrustedKey != "":
		ok, err := store.Delete(ctx, *deleteTrustedKey)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("no trusted key with fingerprint %s", *deleteTrustedKey)
		}
		fmt.Println("Trusted key deleted")
	default:
		keys, err := store.List(ctx)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			fmt.Println("No trusted keys")
		}
		for _, k := range keys {
			fmt.Printf("%s  %s  (added %s)\n", k.Fingerprint, k.Name, k.CreatedAt.Format(time.RFC3339))
		}
	}
	return nil
}
