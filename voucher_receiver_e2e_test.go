// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/sqlite"
	"github.com/fido-device-onboard/go-fdo/transfer"
)

// TestVoucherReceiver_SupplierTrustAndPush runs the receiver as configured by
// setupDID + setupVoucherReceiver: did:web document from did.base_url,
// FDOKeyAuth limited to trusted suppliers, PEM push stored locally.
func TestVoucherReceiver_SupplierTrustAndPush(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	state, err := sqlite.Open(filepath.Join(dir, "fdo.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	owner, supplier, stranger := newTestKey(t), newTestKey(t), newTestKey(t)
	if err := state.AddOwnerKey(protocol.Secp384r1KeyType, owner, nil); err != nil {
		t.Fatal(err)
	}
	if err := InitVoucherReceiverTokensTable(state.DB()); err != nil {
		t.Fatal(err)
	}
	if err := InitVoucherReceiverAuditTable(state.DB()); err != nil {
		t.Fatal(err)
	}
	if err := InitTrustedKeysTable(state.DB()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTrustedKeyStore(state.DB()).Add(ctx, "Acme", pemOf(t, &supplier.PublicKey)); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Server.Addr = "127.0.0.1:8080"
	cfg.DID = DIDConfig{BaseURL: "https://192.168.200.29", ServeDocument: true, KeyType: "ec384"}
	cfg.VoucherReceiver = VoucherReceiverConfig{
		Enabled: true, Endpoint: "/api/v1/vouchers", AuthMethod: "fdokeyauth", RequireAuth: true,
		ValidateOwnership: true, RequireTrustedManufacturer: true, RequireTrustedSupplier: true,
	}
	cfg.TO0.Bypass = true
	mux := http.NewServeMux()
	signer, err := setupDID(ctx, cfg, mux, state)
	if err != nil {
		t.Fatal(err)
	}
	voucherDir := filepath.Join(dir, "vouchers")
	setupVoucherReceiver(cfg, mux, state, signer, &DeviceStorageManager{VoucherDir: voucherDir, DB: state, Config: cfg}, nil)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// DID document: did:web without the default port, https service URL.
	resp, err := http.Get(ts.URL + "/.well-known/did.json") //nolint:noctx
	if err != nil {
		t.Fatal(err)
	}
	var doc did.Document
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if doc.ID != "did:web:192.168.200.29" {
		t.Errorf("did id %q", doc.ID)
	}
	if b, _ := json.Marshal(doc); !strings.Contains(string(b), `"https://192.168.200.29/api/v1/vouchers"`) {
		t.Errorf("recipient URL missing from %s", b)
	}

	// FDOKeyAuth: an untrusted caller key is refused, a trusted supplier gets a token.
	if _, err := (&transfer.FDOKeyAuthClient{CallerKey: stranger, BaseURL: ts.URL, PathPrefix: "/api/v1/vouchers"}).Authenticate(); err == nil || !strings.Contains(err.Error(), "not recognized") {
		t.Fatalf("untrusted supplier: want 'key not recognized', got %v", err)
	}
	res, err := (&transfer.FDOKeyAuthClient{CallerKey: supplier, BaseURL: ts.URL, PathPrefix: "/api/v1/vouchers"}).Authenticate()
	if err != nil {
		t.Fatalf("trusted supplier: %v", err)
	}

	push := func(data *transfer.VoucherData) error {
		return (&transfer.HTTPPushSender{HTTPClient: ts.Client()}).Push(ctx,
			transfer.PushDestination{URL: ts.URL + "/api/v1/vouchers", Token: res.SessionToken}, data)
	}
	// Voucher made by the trusted manufacturer, signed over to our owner key: stored.
	good := testSignedVoucher(t, supplier, &owner.PublicKey)
	good.OrderNumber, good.Reference = "o0007", "LAB-7"
	if err := push(good); err != nil {
		t.Fatalf("push: %v", err)
	}
	if _, err := os.Stat(filepath.Join(voucherDir, good.GUID+".fdoov")); err != nil {
		t.Fatalf("voucher not stored: %v", err)
	}
	// The supplier's sales metadata is recorded (audit row written after the response).
	var order, ref string
	for i := 0; i < 50 && order == ""; i++ {
		time.Sleep(20 * time.Millisecond)
		order, ref = voucherSalesInfo(ctx, state.DB(), good.Voucher.Header.Val.GUID)
	}
	if order != "o0007" || ref != "LAB-7" {
		t.Fatalf("order/reference: got %q/%q, want o0007/LAB-7", order, ref)
	}
	// Made by an untrusted manufacturer: 403 to the sender.
	var pe *transfer.PushError
	if err := push(testSignedVoucher(t, stranger, &owner.PublicKey)); !errors.As(err, &pe) || pe.StatusCode != http.StatusForbidden {
		t.Fatalf("untrusted manufacturer: want 403, got %v", err)
	}
	// No token: 401.
	if err := (&transfer.HTTPPushSender{HTTPClient: ts.Client()}).Push(ctx, transfer.PushDestination{URL: ts.URL + "/api/v1/vouchers"}, good); !errors.As(err, &pe) || pe.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: want 401, got %v", err)
	}
}
