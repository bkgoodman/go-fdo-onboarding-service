// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/sqlite"
	"github.com/fido-device-onboard/go-fdo/transfer"
)

func testSelfSignedCert(k *ecdsa.PrivateKey) (*x509.Certificate, error) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// testSignedVoucher builds a voucher made by mfg and extended to owner.
func testSignedVoucher(t *testing.T, mfg *ecdsa.PrivateKey, owner crypto.PublicKey) *transfer.VoucherData {
	t.Helper()
	mfgPub, err := protocol.NewPublicKey(protocol.Secp384r1KeyType, &mfg.PublicKey, false)
	if err != nil {
		t.Fatal(err)
	}
	var guid protocol.GUID
	_, _ = rand.Read(guid[:])
	devKey := newTestKey(t)
	ov := &fdo.Voucher{
		Version: 101,
		Header: *cbor.NewBstr(fdo.VoucherHeader{
			Version: 101, GUID: guid, DeviceInfo: "test-device", ManufacturerKey: *mfgPub,
			CertChainHash: &protocol.Hash{Algorithm: protocol.Sha384Hash, Value: make([]byte, 48)},
		}),
		Hmac: protocol.Hmac{Algorithm: protocol.HmacSha384Hash, Value: make([]byte, 48)},
	}
	devCert, err := testSelfSignedCert(devKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := []*cbor.X509Certificate{(*cbor.X509Certificate)(devCert)}
	ov.CertChain = &chain
	ext, err := fdo.ExtendVoucher(ov, mfg, owner.(*ecdsa.PublicKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cbor.Marshal(ext)
	if err != nil {
		t.Fatal(err)
	}
	return &transfer.VoucherData{VoucherInfo: transfer.VoucherInfo{GUID: hex.EncodeToString(guid[:])}, Voucher: ext, Raw: raw}
}

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	state, err := sqlite.Open(filepath.Join(t.TempDir(), "t.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	db := state.DB()
	if err := InitTrustedKeysTable(db); err != nil {
		t.Fatal(err)
	}
	return db
}

func fp(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	b, err := did.FingerprintFDO(pub)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func wantStatus(t *testing.T, err error, status int) {
	t.Helper()
	var pe *transfer.PushError
	if !errors.As(err, &pe) || pe.StatusCode != status {
		t.Fatalf("want PushError %d, got %v", status, err)
	}
}

func pemOf(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	b, err := did.ExportPublicKeyPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTrustedKeyStore(t *testing.T) {
	ctx := context.Background()
	s := NewTrustedKeyStore(testDB(t))
	k := newTestKey(t)
	added, err := s.Add(ctx, "Acme", pemOf(t, &k.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if added.Fingerprint != fp(t, &k.PublicKey) {
		t.Fatalf("fingerprint mismatch")
	}
	if _, err := s.Add(ctx, "Acme renamed", pemOf(t, &k.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(ctx, "bad", "not a key"); err == nil {
		t.Fatal("expected error for a bad key")
	}
	if _, err := s.Add(ctx, " ", pemOf(t, &k.PublicKey)); err == nil {
		t.Fatal("expected error for an empty name")
	}
	list, _ := s.List(ctx)
	if len(list) != 1 || list[0].Name != "Acme renamed" {
		t.Fatalf("list: %+v", list)
	}
	// The same key in a voucher's FDO encoding (X5Chain/X509/COSE) matches.
	pk, _ := protocol.NewPublicKey(protocol.Secp384r1KeyType, &k.PublicKey, true)
	if got, _ := s.LookupProtocolKey(ctx, *pk); got == nil {
		t.Fatal("COSE-encoded key not found")
	}
	if ok, _ := s.Delete(ctx, strings.ToUpper(added.Fingerprint)); !ok {
		t.Fatal("delete failed")
	}
	if ok, _ := s.Delete(ctx, added.Fingerprint); ok {
		t.Fatal("second delete should report not found")
	}
}

func TestReceiverStore_Checks(t *testing.T) {
	ctx := context.Background()
	mfg, other, owner := newTestKey(t), newTestKey(t), newTestKey(t)
	trusted := NewTrustedKeyStore(testDB(t))
	if _, err := trusted.Add(ctx, "Acme", pemOf(t, &mfg.PublicKey)); err != nil {
		t.Fatal(err)
	}
	s := &receiverStore{
		PullVoucherStore: NewPullVoucherStore(t.TempDir()),
		cfg:              VoucherReceiverConfig{ValidateOwnership: true, RequireTrustedManufacturer: true},
		ownerFPs:         map[string]bool{fp(t, &owner.PublicKey): true},
		trusted:          trusted,
	}

	// Positive: trusted manufacturer, signed over to us -> stored locally.
	if path, err := s.Save(ctx, testSignedVoucher(t, mfg, &owner.PublicKey)); err != nil || !strings.HasSuffix(path, ".fdoov") {
		t.Fatalf("valid voucher: path %q err %v", path, err)
	}
	// Negative: signed over to someone else.
	_, err := s.Save(ctx, testSignedVoucher(t, mfg, &other.PublicKey))
	wantStatus(t, err, http.StatusForbidden)
	// Negative: untrusted manufacturer.
	_, err = s.Save(ctx, testSignedVoucher(t, other, &owner.PublicKey))
	wantStatus(t, err, http.StatusForbidden)
	// Negative: entry signed by a key that is not the manufacturer's (forged chain
	// claiming the trusted manufacturer key in the header).
	forged := testSignedVoucher(t, other, &owner.PublicKey)
	mfgPub, _ := protocol.NewPublicKey(protocol.Secp384r1KeyType, &mfg.PublicKey, false)
	forged.Voucher.Header.Val.ManufacturerKey = *mfgPub
	_, err = s.Save(ctx, forged)
	wantStatus(t, err, http.StatusBadRequest)

	// Checks off: anything with a valid chain is accepted.
	s.cfg = VoucherReceiverConfig{}
	if _, err := s.Save(ctx, testSignedVoucher(t, other, &other.PublicKey)); err != nil {
		t.Fatalf("checks off: %v", err)
	}
}

func TestReceiverStore_Forward(t *testing.T) {
	ctx := context.Background()
	mfg, owner := newTestKey(t), newTestKey(t)
	var gotBody, gotUser, gotType string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Digest ") {
			w.Header().Set("WWW-Authenticate", `Digest realm="r", nonce="n", qop="auth"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.Contains(r.Header.Get("Authorization"), `username="apiUser"`) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotBody, gotUser, gotType = string(b), r.Header.Get("Uploading-User"), r.Header.Get("Content-Type")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("store says"))
	}))
	defer srv.Close()

	fwd := VoucherForwardConfig{URL: srv.URL, Username: "apiUser", Password: "pw", FDO11Only: true}
	s := &receiverStore{
		PullVoucherStore: NewPullVoucherStore(t.TempDir()),
		cfg:              VoucherReceiverConfig{ValidateOwnership: true, Forward: fwd},
		ownerFPs:         map[string]bool{fp(t, &owner.PublicKey): true},
		trusted:          NewTrustedKeyStore(testDB(t)),
		forwarder:        newVoucherForwarder(fwd),
	}
	data := testSignedVoucher(t, mfg, &owner.PublicKey)
	if _, err := s.Save(ctx, data); err != nil {
		t.Fatalf("forward: %v", err)
	}
	if !strings.HasSuffix(gotBody, "-----END OWNERSHIP VOUCHER-----") {
		t.Fatalf("forwarded PEM must end with the footer (no newline) for the Java owner: %q", gotBody[len(gotBody)-40:])
	}
	if !strings.HasPrefix(gotBody, "-----BEGIN OWNERSHIP VOUCHER-----") || gotUser != "voucher-receiver" || gotType != "text/plain" {
		t.Fatalf("forwarded body/headers wrong: user %q type %q body %.40q", gotUser, gotType, gotBody)
	}
	if v, err := fdo.ParseVoucherPEM([]byte(gotBody)); err != nil || v.Header.Val.GUID != data.Voucher.Header.Val.GUID {
		t.Fatalf("forwarded PEM is not the voucher: %v", err)
	}

	for _, tc := range []struct{ store, want int }{
		{http.StatusConflict, http.StatusConflict},
		{http.StatusBadRequest, http.StatusBadRequest},
		{http.StatusInternalServerError, http.StatusServiceUnavailable},
	} {
		status = tc.store
		_, err := s.Save(ctx, testSignedVoucher(t, mfg, &owner.PublicKey))
		wantStatus(t, err, tc.want)
	}

	// Wrong forward credentials -> 502 (our problem, not the sender's).
	bad := fwd
	bad.Username = "nobody"
	s.forwarder = newVoucherForwarder(bad)
	_, err := s.Save(ctx, testSignedVoucher(t, mfg, &owner.PublicKey))
	wantStatus(t, err, http.StatusBadGateway)

	// fdo11_only: a 2.0-format voucher is refused before forwarding.
	s.forwarder = newVoucherForwarder(fwd)
	v20 := testSignedVoucher(t, mfg, &owner.PublicKey)
	v20.Voucher.Version = 200
	_, err = s.Save(ctx, v20)
	wantStatus(t, err, http.StatusBadRequest)

	// Unreachable store -> 503.
	down := fwd
	down.URL = "http://127.0.0.1:1/vouchers"
	s.forwarder = newVoucherForwarder(down)
	_, err = s.Save(ctx, testSignedVoucher(t, mfg, &owner.PublicKey))
	wantStatus(t, err, http.StatusServiceUnavailable)
}

func TestTrustedKeyStore_DIDWebAndPullURL(t *testing.T) {
	ctx := context.Background()
	mfg, other := newTestKey(t), newTestKey(t)
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	uri := did.WebDID(strings.TrimPrefix(ts.URL, "https://"), "")
	doc, err := did.NewDocument(uri, &mfg.PublicKey, "", ts.URL+"/partner/vouchers")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := did.NewHandler(doc)
	h.RegisterHandlers(mux, "")

	s := NewTrustedKeyStore(testDB(t))
	// Default resolver verifies TLS: the test server's certificate is not trusted.
	if _, err := s.AddInput(ctx, TrustedKeyInput{Name: "Acme", DID: uri}); err == nil {
		t.Fatal("did:web over untrusted TLS should fail with the default resolver")
	}
	s.Resolver = trustedKeyResolver(&Config{DID: DIDConfig{ResolverInsecureTLS: true}})
	k, err := s.AddInput(ctx, TrustedKeyInput{Name: "Acme", DID: uri})
	if err != nil {
		t.Fatal(err)
	}
	if k.Fingerprint != fp(t, &mfg.PublicKey) || k.DID != uri || k.PullURL != ts.URL+"/partner/vouchers" {
		t.Fatalf("stored %+v", k)
	}
	// DID plus the same key (PEM) is fine; a different key is refused.
	if _, err := s.AddInput(ctx, TrustedKeyInput{Name: "Acme", DID: uri, PublicKey: pemOf(t, &mfg.PublicKey)}); err != nil {
		t.Fatalf("matching PEM: %v", err)
	}
	if _, err := s.AddInput(ctx, TrustedKeyInput{Name: "Acme", DID: uri, PublicKey: pemOf(t, &other.PublicKey)}); err == nil {
		t.Fatal("mismatching PEM should fail")
	}
	// did:key in the public_key field counts as a DID; explicit pull URL kept; bad URL refused.
	otherDID, _ := did.FormatDIDKey(&other.PublicKey)
	k2, err := s.AddInput(ctx, TrustedKeyInput{Name: "Other", PublicKey: otherDID, PullURL: "https://other.example/vouchers"})
	if err != nil || k2.DID != otherDID || k2.PullURL != "https://other.example/vouchers" {
		t.Fatalf("did:key entry: %+v %v", k2, err)
	}
	if _, err := s.AddInput(ctx, TrustedKeyInput{Name: "Bad", PublicKey: otherDID, PullURL: "ftp://x"}); err == nil {
		t.Fatal("bad pull URL should fail")
	}
	if _, err := s.AddInput(ctx, TrustedKeyInput{Name: "Empty"}); err == nil {
		t.Fatal("no DID or key should fail")
	}
	list, _ := s.List(ctx)
	if len(list) != 2 || list[0].PullURL == "" {
		t.Fatalf("list %+v", list)
	}
}

func TestTrustedKeyStore_NameFromDIDDocument(t *testing.T) {
	ctx := context.Background()
	named, unnamed := newTestKey(t), newTestKey(t)
	serve := func(key *ecdsa.PrivateKey, name string) string {
		mux := http.NewServeMux()
		ts := httptest.NewTLSServer(mux)
		t.Cleanup(ts.Close)
		uri := did.WebDID(strings.TrimPrefix(ts.URL, "https://"), "")
		doc, err := did.NewDocument(uri, &key.PublicKey, "", "")
		if err != nil {
			t.Fatal(err)
		}
		doc.SetName(name)
		h, _ := did.NewHandler(doc)
		h.RegisterHandlers(mux, "")
		return uri
	}
	namedDID, unnamedDID := serve(named, "Acme Machines"), serve(unnamed, "")
	s := NewTrustedKeyStore(testDB(t))
	s.Resolver = trustedKeyResolver(&Config{DID: DIDConfig{ResolverInsecureTLS: true}})

	// No name given: taken from the DID document.
	k, err := s.AddInput(ctx, TrustedKeyInput{DID: namedDID})
	if err != nil || k.Name != "Acme Machines" {
		t.Fatalf("name from document: %+v %v", k, err)
	}
	// A given name overrides the document's.
	if k, err = s.AddInput(ctx, TrustedKeyInput{Name: "Acme (EMEA)", DID: namedDID}); err != nil || k.Name != "Acme (EMEA)" {
		t.Fatalf("override: %+v %v", k, err)
	}
	// Negative: document without a name and no name given.
	if _, err := s.AddInput(ctx, TrustedKeyInput{DID: unnamedDID}); err == nil || !strings.Contains(err.Error(), "name is required") {
		t.Fatalf("unnamed document without name: want 'name is required', got %v", err)
	}
	if k, err = s.AddInput(ctx, TrustedKeyInput{Name: "Other", DID: unnamedDID}); err != nil || k.Name != "Other" {
		t.Fatalf("unnamed document with name: %+v %v", k, err)
	}
}

func TestInitTrustedKeysTable_AddsColumns(t *testing.T) {
	state, err := sqlite.Open(filepath.Join(t.TempDir(), "old.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	if _, err := state.DB().Exec(`CREATE TABLE voucher_trusted_keys (fingerprint TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL, created_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // idempotent
		if err := InitTrustedKeysTable(state.DB()); err != nil {
			t.Fatal(err)
		}
	}
	k := newTestKey(t)
	if _, err := NewTrustedKeyStore(state.DB()).AddInput(context.Background(), TrustedKeyInput{Name: "x", PublicKey: pemOf(t, &k.PublicKey), PullURL: "https://h/v"}); err != nil {
		t.Fatal(err)
	}
}

// testChainVoucher builds a voucher made by mfg, extended through each key in hops (each hop
// signed by the previous key).
func testChainVoucher(t *testing.T, mfg *ecdsa.PrivateKey, hops ...*ecdsa.PrivateKey) *transfer.VoucherData {
	t.Helper()
	vd := testSignedVoucher(t, mfg, &hops[0].PublicKey)
	ov := vd.Voucher
	for i := 1; i < len(hops); i++ {
		var err error
		if ov, err = fdo.ExtendVoucher(ov, hops[i-1], &hops[i].PublicKey, nil); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := cbor.Marshal(ov)
	if err != nil {
		t.Fatal(err)
	}
	return &transfer.VoucherData{VoucherInfo: vd.VoucherInfo, Voucher: ov, Raw: raw}
}

// The owner trusts the supplier that signed the voucher over to it, not the factory key that
// created it (ephemeral per device, unknown to the owner).
func TestReceiverStore_TrustedPreviousOwner(t *testing.T) {
	ctx := context.Background()
	factory, acme, other, owner := newTestKey(t), newTestKey(t), newTestKey(t), newTestKey(t)
	trusted := NewTrustedKeyStore(testDB(t))
	if _, err := trusted.Add(ctx, "Acme Machines", pemOf(t, &acme.PublicKey)); err != nil {
		t.Fatal(err)
	}
	s := &receiverStore{
		PullVoucherStore: NewPullVoucherStore(t.TempDir()),
		cfg:              VoucherReceiverConfig{ValidateOwnership: true, RequireTrustedPreviousOwner: true},
		ownerFPs:         map[string]bool{fp(t, &owner.PublicKey): true},
		trusted:          trusted,
	}
	// Positive: untrusted (ephemeral) factory key -> Acme -> us.
	if _, err := s.Save(ctx, testChainVoucher(t, factory, acme, owner)); err != nil {
		t.Fatalf("factory -> trusted supplier -> owner: %v", err)
	}
	// Positive: single hop from a trusted supplier that made the device itself.
	if _, err := s.Save(ctx, testChainVoucher(t, acme, owner)); err != nil {
		t.Fatalf("trusted supplier -> owner: %v", err)
	}
	// Negative: Acme in the chain, but the voucher came to us from someone else.
	_, err := s.Save(ctx, testChainVoucher(t, factory, acme, other, owner))
	wantStatus(t, err, http.StatusForbidden)
	// Negative: untrusted factory signs straight to us.
	_, err = s.Save(ctx, testChainVoucher(t, factory, owner))
	wantStatus(t, err, http.StatusForbidden)
	// The manufacturer check would have refused the first, valid supply chain.
	s.cfg = VoucherReceiverConfig{ValidateOwnership: true, RequireTrustedManufacturer: true}
	_, err = s.Save(ctx, testChainVoucher(t, factory, acme, owner))
	wantStatus(t, err, http.StatusForbidden)
}
