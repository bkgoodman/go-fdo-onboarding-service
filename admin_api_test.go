// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/sqlite"
)

func TestAdminAPI(t *testing.T) {
	ctx := context.Background()
	state, err := sqlite.Open(filepath.Join(t.TempDir(), "fdo.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	owner, mfg := newTestKey(t), newTestKey(t)
	if err := state.AddOwnerKey(protocol.Secp384r1KeyType, owner, nil); err != nil {
		t.Fatal(err)
	}
	if err := InitTrustedKeysTable(state.DB()); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.DID = DIDConfig{BaseURL: "https://192.168.200.29", ServeDocument: true, KeyType: "ec384", Name: "Desert Edge Logistics"}
	cfg.VoucherReceiver = VoucherReceiverConfig{Enabled: true, Endpoint: "/fdo/v1/vouchers", RequireTrustedManufacturer: true}
	cfg.AdminAPI.Token = "admin-secret"
	mux := http.NewServeMux()
	id, err := buildDIDIdentity(ctx, cfg, mux, state)
	if err != nil {
		t.Fatal(err)
	}
	setupAdminAPI(cfg, mux, state, id, state.Voucher)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	do := func(method, path, token, body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body)) //nolint:noctx
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp, m
	}

	// Negative: no token / wrong token.
	for _, tok := range []string{"", "wrong"} {
		if resp, _ := do("GET", "/api/v1/admin/voucher-exchange", tok, ""); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: want 401, got %d", tok, resp.StatusCode)
		}
	}

	resp, info := do("GET", "/api/v1/admin/voucher-exchange", "admin-secret", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("identity: %d", resp.StatusCode)
	}
	for k, want := range map[string]any{
		"did_web":                      "did:web:192.168.200.29",
		"did_web_document_url":         "https://192.168.200.29/.well-known/did.json",
		"push_url":                     "https://192.168.200.29/fdo/v1/vouchers",
		"auth_hello_url":               "https://192.168.200.29/fdo/v1/vouchers/auth/hello",
		"owner_key_fingerprint":        fp(t, &owner.PublicKey),
		"require_trusted_manufacturer": true,
	} {
		if info[k] != want {
			t.Errorf("%s = %v, want %v", k, info[k], want)
		}
	}
	if spki, ok := info["owner_key_spki_sha256"].(string); !ok || len(spki) != 64 {
		t.Errorf("owner_key_spki_sha256 = %v", info["owner_key_spki_sha256"])
	}
	pub, err := did.ParseDIDKey(info["did_key"].(string))
	if err != nil || !owner.PublicKey.Equal(pub) {
		t.Errorf("did_key does not decode to the owner key: %v", err)
	}
	if !strings.Contains(info["owner_key_pem"].(string), "BEGIN PUBLIC KEY") {
		t.Error("owner_key_pem missing")
	}

	// did.name is published in our DID document.
	if res, err := http.Get(ts.URL + "/.well-known/did.json"); err != nil { //nolint:noctx
		t.Fatal(err)
	} else {
		var doc did.Document
		_ = json.NewDecoder(res.Body).Decode(&doc)
		_ = res.Body.Close()
		if doc.Name() != "Desert Edge Logistics" {
			t.Errorf("DID document name = %q", doc.Name())
		}
	}

	// Trusted keys: add (did:key form), list, delete.
	mfgDID, _ := did.FormatDIDKey(&mfg.PublicKey)
	// resolve-did (pre-fill): did:key has no name; not a DID -> 400; no token -> 401.
	if resp, r := do("GET", "/api/v1/admin/resolve-did?did="+mfgDID, "admin-secret", ""); resp.StatusCode != http.StatusOK || r["name"] != "" || len(r["spki_sha256"].(string)) != 64 {
		t.Fatalf("resolve-did: %d %v", resp.StatusCode, r)
	}
	if resp, _ := do("GET", "/api/v1/admin/resolve-did?did=junk", "admin-secret", ""); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("resolve-did junk: want 400, got %d", resp.StatusCode)
	}
	if resp, _ := do("GET", "/api/v1/admin/resolve-did?did="+mfgDID, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("resolve-did without token: want 401, got %d", resp.StatusCode)
	}
	// did:key without a name: refused (nothing to take the name from).
	if resp, _ := do("POST", "/api/v1/admin/trusted-keys", "admin-secret", `{"public_key":"`+mfgDID+`"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("did:key without name: want 400, got %d", resp.StatusCode)
	}
	body, _ := json.Marshal(map[string]string{"name": "Acme", "public_key": mfgDID})
	if resp, k := do("POST", "/api/v1/admin/trusted-keys", "admin-secret", string(body)); resp.StatusCode != http.StatusCreated || k["fingerprint"] != fp(t, &mfg.PublicKey) {
		t.Fatalf("add: %d %v", resp.StatusCode, k)
	}
	if resp, _ := do("POST", "/api/v1/admin/trusted-keys", "admin-secret", `{"name":"x","public_key":"junk"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad key: want 400, got %d", resp.StatusCode)
	}
	if resp, _ := do("POST", "/api/v1/admin/trusted-keys", "", string(body)); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("add without token: want 401, got %d", resp.StatusCode)
	}
	_, list := do("GET", "/api/v1/admin/trusted-keys", "admin-secret", "")
	if keys, _ := list["keys"].([]any); len(keys) != 1 {
		t.Fatalf("list: %v", list)
	}
	if keys := list["keys"].([]any); keys[0].(map[string]any)["spki_sha256"] == nil {
		t.Error("spki_sha256 missing from list")
	}
	// Pull: no pull URL -> 400; with one -> 501 (not implemented yet); unknown -> 404.
	if resp, _ := do("POST", "/api/v1/admin/trusted-keys/"+fp(t, &mfg.PublicKey)+"/pull", "admin-secret", ""); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("pull without URL: want 400, got %d", resp.StatusCode)
	}
	withURL, _ := json.Marshal(map[string]string{"name": "Acme", "public_key": mfgDID, "pull_url": "https://acme.example/vouchers"})
	do("POST", "/api/v1/admin/trusted-keys", "admin-secret", string(withURL))
	if resp, _ := do("POST", "/api/v1/admin/trusted-keys/"+fp(t, &mfg.PublicKey)+"/pull", "admin-secret", ""); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("pull: want 501, got %d", resp.StatusCode)
	}
	if resp, _ := do("POST", "/api/v1/admin/trusted-keys/00/pull", "admin-secret", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("pull unknown: want 404, got %d", resp.StatusCode)
	}
	if resp, _ := do("DELETE", "/api/v1/admin/trusted-keys/"+fp(t, &mfg.PublicKey), "admin-secret", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if resp, _ := do("DELETE", "/api/v1/admin/trusted-keys/"+fp(t, &mfg.PublicKey), "admin-secret", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete: want 404, got %d", resp.StatusCode)
	}

	// Serial/model recorded at voucher receipt.
	if err := InitVoucherReceiverAuditTable(state.DB()); err != nil {
		t.Fatal(err)
	}
	guid := protocol.GUID{0xf9, 0x7a, 0x95, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if _, err := state.DB().Exec(`INSERT INTO voucher_receiver_audit (guid, serial, model, order_number, reference, manufacturer, source_ip, token_used, received_at, file_size) VALUES (?, 'ACME-RK0001', 'Rocket Mini', 'o0007', 'PO-4471', '', '', '', ?, 0)`, guid[:], 1); err != nil {
		t.Fatal(err)
	}
	// A later voucher_source row (OVEExtra device type) does not override the pushed model.
	if _, err := state.DB().Exec(`INSERT INTO voucher_receiver_audit (guid, serial, model, manufacturer, source_ip, token_used, received_at, file_size) VALUES (?, 'ACME-RK0001', 'Dell GB10', '', 'voucher_source', '', ?, 0)`, guid[:], 2000000); err != nil {
		t.Fatal(err)
	}
	if resp, v := do("GET", "/api/v1/admin/vouchers/"+guid.String(), "admin-secret", ""); resp.StatusCode != http.StatusOK || v["model"] != "Rocket Mini" || v["serial"] != "ACME-RK0001" || v["order"] != "o0007" || v["reference"] != "PO-4471" {
		t.Fatalf("voucher info: %d %v", resp.StatusCode, v)
	}
	if resp, _ := do("GET", "/api/v1/admin/vouchers/00000000000000000000000000000000", "admin-secret", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown GUID: want 404, got %d", resp.StatusCode)
	}
	if resp, _ := do("GET", "/api/v1/admin/vouchers/xyz", "admin-secret", ""); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad GUID: want 400, got %d", resp.StatusCode)
	}
	if resp, _ := do("GET", "/api/v1/admin/vouchers/"+guid.String(), "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("voucher info without token: want 401, got %d", resp.StatusCode)
	}

	// Disabled without a token.
	mux2 := http.NewServeMux()
	setupAdminAPI(&Config{}, mux2, state, id, state.Voucher)
	rec := httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/admin/voucher-exchange", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("API without token config should not exist, got %d", rec.Code)
	}
}
