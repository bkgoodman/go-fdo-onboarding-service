// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/sqlite"
)

// AdminAPIConfig enables the voucher exchange admin API (identity + trusted
// manufacturer keys) for a management UI. Bearer token; keep it cluster-internal
// (do not route /api/v1/admin/ from the public gateway).
type AdminAPIConfig struct {
	Token string `yaml:"token"` // empty = API disabled
}

// VoucherExchangeInfo is what a manufacturer needs to send us vouchers, plus the receiver's policy.
type VoucherExchangeInfo struct {
	DIDWeb              string `json:"did_web,omitempty"`
	DIDWebDocumentURL   string `json:"did_web_document_url,omitempty"`
	DIDKey              string `json:"did_key,omitempty"`
	PushURL             string `json:"push_url,omitempty"`
	AuthHelloURL        string `json:"auth_hello_url,omitempty"`
	AuthProveURL        string `json:"auth_prove_url,omitempty"`
	OwnerKeyPEM         string `json:"owner_key_pem,omitempty"`
	OwnerKeyFingerprint string `json:"owner_key_fingerprint,omitempty"` // hex SHA-256 FDO fingerprint
	OwnerKeySPKISHA256  string `json:"owner_key_spki_sha256,omitempty"` // hex SHA-256 of the DER SubjectPublicKeyInfo (openssl)
	OwnerKeyType        string `json:"owner_key_type,omitempty"`
	ReceiverEnabled     bool   `json:"receiver_enabled"`
	AuthMethod          string `json:"auth_method,omitempty"`
	RequireAuth         bool   `json:"require_auth"`
	ValidateOwnership   bool   `json:"validate_ownership"`
	RequireTrustedPrev  bool   `json:"require_trusted_previous_owner"`
	RequireTrustedMfg   bool   `json:"require_trusted_manufacturer"`
	RequireTrustedSup   bool   `json:"require_trusted_supplier"`
	Forwarding          bool   `json:"forwarding"`
	FDO11Only           bool   `json:"fdo11_only"`
	TrustedKeyCount     int    `json:"trusted_key_count"`
}

// setupAdminAPI registers the admin endpoints:
//
//	GET    /api/v1/admin/voucher-exchange            identity, URLs and receiver policy
//	GET    /api/v1/admin/trusted-keys                list trusted manufacturer keys
//	POST   /api/v1/admin/trusted-keys                {"name", "did" (did:web/did:key), "public_key" (PEM/did:key), "pull_url"}
//	DELETE /api/v1/admin/trusted-keys/{fingerprint}
//	GET    /api/v1/admin/resolve-did?did=...         name, key and endpoints of a DID (to pre-fill the add form)
//	GET    /api/v1/admin/vouchers/{guid}             serial, model, order and reference recorded when the voucher was received
//	GET    /api/v1/admin/vouchers/{guid}/tpm         TPM data the manufacturer recorded in the voucher (EK, PCR baseline)
//	GET    /api/v1/admin/vouchers/{guid}/inspect     the whole voucher decoded (header, certificates, owners, OVEExtraInfo, PEM)
//	POST   /api/v1/admin/trusted-keys/{fingerprint}/pull  (not implemented yet: 501)
//
// vouchers finds a device's voucher (database, files, then voucher_source): pushed vouchers are
// forwarded to the orchestrator's voucher store and fetched from there at TO2.
func setupAdminAPI(cfg *Config, mux *http.ServeMux, state *sqlite.DB, id *DIDIdentity, vouchers func(context.Context, protocol.GUID) (*fdo.Voucher, error)) {
	if cfg.AdminAPI.Token == "" {
		return
	}
	store := NewTrustedKeyStore(state.DB())
	store.Resolver = trustedKeyResolver(cfg)
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(cfg.AdminAPI.Token)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("GET /api/v1/admin/voucher-exchange", auth(func(w http.ResponseWriter, r *http.Request) {
		info := VoucherExchangeInfo{
			ReceiverEnabled:    cfg.VoucherReceiver.Enabled,
			AuthMethod:         cfg.VoucherReceiver.AuthMethod,
			RequireAuth:        cfg.VoucherReceiver.RequireAuth,
			ValidateOwnership:  cfg.VoucherReceiver.ValidateOwnership,
			RequireTrustedPrev: cfg.VoucherReceiver.RequireTrustedPreviousOwner,
			RequireTrustedMfg:  cfg.VoucherReceiver.RequireTrustedManufacturer,
			RequireTrustedSup:  cfg.VoucherReceiver.RequireTrustedSupplier,
			Forwarding:         cfg.VoucherReceiver.Forward.URL != "",
			FDO11Only:          cfg.VoucherReceiver.Forward.FDO11Only,
			OwnerKeyType:       cfg.DID.KeyType,
		}
		if info.AuthMethod == "" {
			info.AuthMethod = "both"
		}
		if id != nil {
			info.DIDWeb, info.DIDWebDocumentURL, info.DIDKey = id.DIDWeb, id.DocumentURL, id.DIDKey
			if id.RecipientURL != "" {
				info.PushURL = id.RecipientURL
				info.AuthHelloURL = id.RecipientURL + "/auth/hello"
				info.AuthProveURL = id.RecipientURL + "/auth/prove"
			}
			if pemBytes, err := did.ExportPublicKeyPEM(id.Signer.Public()); err == nil {
				info.OwnerKeyPEM = string(pemBytes)
			}
			if fp, err := did.FingerprintFDO(id.Signer.Public()); err == nil {
				info.OwnerKeyFingerprint = hex.EncodeToString(fp)
			}
			if der, err := x509.MarshalPKIXPublicKey(id.Signer.Public()); err == nil {
				sum := sha256.Sum256(der)
				info.OwnerKeySPKISHA256 = hex.EncodeToString(sum[:])
			}
		}
		if keys, err := store.List(r.Context()); err == nil {
			info.TrustedKeyCount = len(keys)
		}
		writeJSON(w, http.StatusOK, info)
	}))

	mux.HandleFunc("GET /api/v1/admin/trusted-keys", auth(func(w http.ResponseWriter, r *http.Request) {
		keys, err := store.List(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if keys == nil {
			keys = []TrustedKey{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
	}))

	mux.HandleFunc("POST /api/v1/admin/trusted-keys", auth(func(w http.ResponseWriter, r *http.Request) {
		var req TrustedKeyInput
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		k, err := store.AddInput(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		slog.Info("admin: trusted key added", "fingerprint", k.Fingerprint, "name", k.Name)
		writeJSON(w, http.StatusCreated, k)
	}))

	mux.HandleFunc("GET /api/v1/admin/resolve-did", auth(func(w http.ResponseWriter, r *http.Request) {
		d := strings.TrimSpace(r.URL.Query().Get("did"))
		if !strings.HasPrefix(d, "did:") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a DID"})
			return
		}
		res, err := store.resolver().Resolve(r.Context(), d)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		out := map[string]string{"did": d, "name": res.Name, "push_url": res.VoucherRecipientURL, "pull_url": holderURL(res.Document)}
		if der, err := x509.MarshalPKIXPublicKey(res.PublicKey); err == nil {
			sum := sha256.Sum256(der)
			out["spki_sha256"] = hex.EncodeToString(sum[:])
		}
		writeJSON(w, http.StatusOK, out)
	}))

	mux.HandleFunc("GET /api/v1/admin/vouchers/{guid}", auth(func(w http.ResponseWriter, r *http.Request) {
		b, err := hex.DecodeString(strings.ReplaceAll(r.PathValue("guid"), "-", ""))
		if err != nil || len(b) != len(protocol.GUID{}) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid GUID"})
			return
		}
		var guid protocol.GUID
		copy(guid[:], b)
		serial, model := voucherSerialModel(r.Context(), state.DB(), guid)
		order, reference := voucherSalesInfo(r.Context(), state.DB(), guid)
		if serial == "" && model == "" && order == "" && reference == "" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no voucher received for this GUID"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"guid": guid.String(), "serial": serial, "model": model, "order": order, "reference": reference})
	}))

	mux.HandleFunc("GET /api/v1/admin/vouchers/{guid}/tpm", auth(func(w http.ResponseWriter, r *http.Request) {
		b, err := hex.DecodeString(strings.ReplaceAll(r.PathValue("guid"), "-", ""))
		if err != nil || len(b) != len(protocol.GUID{}) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid GUID"})
			return
		}
		var guid protocol.GUID
		copy(guid[:], b)
		ov, err := vouchers(r.Context(), guid)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no voucher for this GUID"})
			return
		}
		writeJSON(w, http.StatusOK, voucherTPMInfo(ov))
	}))

	mux.HandleFunc("GET /api/v1/admin/vouchers/{guid}/inspect", auth(func(w http.ResponseWriter, r *http.Request) {
		b, err := hex.DecodeString(strings.ReplaceAll(r.PathValue("guid"), "-", ""))
		if err != nil || len(b) != len(protocol.GUID{}) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid GUID"})
			return
		}
		var guid protocol.GUID
		copy(guid[:], b)
		ov, err := vouchers(r.Context(), guid)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no voucher for this GUID"})
			return
		}
		names, ours := voucherKeyNames(r.Context(), store, state.OwnerKey)
		out, err := inspectVoucher(ov, names, ours)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, out)
	}))

	// Pull vouchers from the manufacturer's voucher service (FDOVoucherHolder). Not implemented yet.
	mux.HandleFunc("POST /api/v1/admin/trusted-keys/{fingerprint}/pull", auth(func(w http.ResponseWriter, r *http.Request) {
		k, err := store.Lookup(r.Context(), strings.ToLower(r.PathValue("fingerprint")))
		switch {
		case err != nil:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		case k == nil:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such trusted key"})
		case k.PullURL == "":
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no pull URL for " + k.Name})
		default:
			slog.Info("admin: pull requested (not implemented)", "manufacturer", k.Name, "pull_url", k.PullURL)
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "pulling vouchers from " + k.PullURL + " is not implemented yet"})
		}
	}))

	mux.HandleFunc("DELETE /api/v1/admin/trusted-keys/{fingerprint}", auth(func(w http.ResponseWriter, r *http.Request) {
		ok, err := store.Delete(r.Context(), r.PathValue("fingerprint"))
		switch {
		case err != nil:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		case !ok:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such trusted key"})
		default:
			slog.Info("admin: trusted key deleted", "fingerprint", r.PathValue("fingerprint"))
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	slog.Info("Admin API enabled", "prefix", "/api/v1/admin/")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
