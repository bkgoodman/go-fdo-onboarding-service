// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/url"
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
	PublicKey   string    `json:"public_key"`            // PEM (PUBLIC KEY)
	DID         string    `json:"did,omitempty"`         // did:web / did:key it was added from
	PullURL     string    `json:"pull_url,omitempty"`    // manufacturer's voucher pull service root (FDOVoucherHolder)
	SPKISHA256  string    `json:"spki_sha256,omitempty"` // hex SHA-256 of the DER SubjectPublicKeyInfo (openssl), derived
	CreatedAt   time.Time `json:"created_at"`
}

// withSPKI fills SPKISHA256 from PublicKey.
func (k *TrustedKey) withSPKI() {
	if block, _ := pem.Decode([]byte(k.PublicKey)); block != nil {
		sum := sha256.Sum256(block.Bytes)
		k.SPKISHA256 = hex.EncodeToString(sum[:])
	}
}

// TrustedKeyInput is a key to trust: a DID (did:web or did:key) and/or a
// public key (PEM or did:key), plus an optional pull URL. With a DID and a
// key, both must name the same key.
type TrustedKeyInput struct {
	Name      string `json:"name"`
	DID       string `json:"did"`
	PublicKey string `json:"public_key"`
	PullURL   string `json:"pull_url"`
}

// InitTrustedKeysTable creates the voucher_trusted_keys table (and adds the
// did / pull_url columns to tables created before they existed).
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
	for _, col := range []string{"did", "pull_url"} {
		if _, err := db.Exec(`ALTER TABLE voucher_trusted_keys ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil &&
			!strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("error adding %s to voucher trusted keys table: %w", col, err)
		}
	}
	return nil
}

// TrustedKeyStore manages trusted manufacturer keys in sqlite.
type TrustedKeyStore struct {
	db *sql.DB
	// Resolver resolves did:web / did:key entries (nil: did.NewResolver, TLS verified).
	Resolver *did.Resolver
}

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
	return s.AddInput(ctx, TrustedKeyInput{Name: name, PublicKey: keyInput})
}

// AddInput stores a trusted key given as a DID and/or a public key. A did:web
// is resolved; its FDOVoucherHolder service becomes the pull URL unless one is given.
func (s *TrustedKeyStore) AddInput(ctx context.Context, in TrustedKeyInput) (*TrustedKey, error) {
	name, didURI, keyIn, pullURL := strings.TrimSpace(in.Name), strings.TrimSpace(in.DID), strings.TrimSpace(in.PublicKey), strings.TrimSpace(in.PullURL)
	if strings.HasPrefix(keyIn, "did:") && didURI == "" {
		didURI, keyIn = keyIn, ""
	}
	if didURI == "" && keyIn == "" {
		return nil, fmt.Errorf("a DID or a public key is required")
	}
	var pub crypto.PublicKey
	if didURI != "" {
		res, err := s.resolver().Resolve(ctx, didURI)
		if err != nil {
			return nil, fmt.Errorf("resolving %s: %w", didURI, err)
		}
		pub = res.PublicKey
		if name == "" {
			name = res.Name
		}
		if pullURL == "" {
			pullURL = holderURL(res.Document)
		}
	}
	if name == "" {
		return nil, fmt.Errorf("name is required (the DID document has no name)")
	}
	if keyIn != "" {
		k, err := ParsePublicKeyInput(keyIn)
		if err != nil {
			return nil, fmt.Errorf("invalid public key: %w", err)
		}
		if pub != nil && !publicKeysEqual(pub, k) {
			return nil, fmt.Errorf("the public key does not match the key of %s", didURI)
		}
		pub = k
	}
	if pullURL != "" {
		if u, err := url.Parse(pullURL); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("invalid pull URL %q", pullURL)
		}
	}
	fp, err := did.FingerprintFDO(pub)
	if err != nil {
		return nil, fmt.Errorf("unsupported public key: %w", err)
	}
	pemBytes, err := did.ExportPublicKeyPEM(pub)
	if err != nil {
		return nil, err
	}
	k := &TrustedKey{Fingerprint: hex.EncodeToString(fp), Name: name, PublicKey: string(pemBytes), DID: didURI, PullURL: pullURL, CreatedAt: time.Now().UTC()}
	_, err = s.db.ExecContext(ctx, `INSERT INTO voucher_trusted_keys (fingerprint, name, public_key, did, pull_url, created_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(fingerprint) DO UPDATE SET name = excluded.name, did = excluded.did, pull_url = excluded.pull_url`,
		k.Fingerprint, k.Name, k.PublicKey, k.DID, k.PullURL, k.CreatedAt.Unix())
	if err != nil {
		return nil, fmt.Errorf("error storing trusted key: %w", err)
	}
	k.withSPKI()
	return k, nil
}

func (s *TrustedKeyStore) resolver() *did.Resolver {
	if s.Resolver == nil {
		return did.NewResolver()
	}
	return s.Resolver
}

// holderURL returns the document's FDOVoucherHolder (pull) endpoint, or "".
func holderURL(doc *did.Document) string {
	if doc == nil {
		return ""
	}
	for _, svc := range doc.Service {
		if svc.Type == did.FDOVoucherHolderServiceType {
			return svc.ServiceEndpoint
		}
	}
	return ""
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ea, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ea.Equal(b)
}

// List returns all trusted keys, oldest first.
func (s *TrustedKeyStore) List(ctx context.Context) ([]TrustedKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT fingerprint, name, public_key, did, pull_url, created_at FROM voucher_trusted_keys ORDER BY created_at, name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []TrustedKey
	for rows.Next() {
		var k TrustedKey
		var created int64
		if err := rows.Scan(&k.Fingerprint, &k.Name, &k.PublicKey, &k.DID, &k.PullURL, &created); err != nil {
			return nil, err
		}
		k.CreatedAt = time.Unix(created, 0).UTC()
		k.withSPKI()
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
	err := s.db.QueryRowContext(ctx, `SELECT fingerprint, name, public_key, did, pull_url, created_at FROM voucher_trusted_keys WHERE fingerprint = ?`, fingerprint).
		Scan(&k.Fingerprint, &k.Name, &k.PublicKey, &k.DID, &k.PullURL, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt = time.Unix(created, 0).UTC()
	k.withSPKI()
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
			return fmt.Errorf("-add-trusted-key wants '<name>=<PEM file, did:key:... or did:web:...>'")
		}
		input := src
		if !strings.HasPrefix(src, "did:") {
			b, err := os.ReadFile(src) //nolint:gosec // operator-supplied key file
			if err != nil {
				return err
			}
			input = string(b)
		}
		store.Resolver = trustedKeyResolver(config)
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

// trustedKeyResolver resolves manufacturer DIDs; did.resolver_insecure_tls skips
// TLS certificate checks for did:web (lab setups without DNS-name TLS).
func trustedKeyResolver(cfg *Config) *did.Resolver {
	if cfg != nil && cfg.DID.ResolverInsecureTLS {
		return &did.Resolver{} // nil HTTPClient: no certificate verification
	}
	return did.NewResolver()
}
