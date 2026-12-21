// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/transfer"
)

// VoucherForwardConfig forwards vouchers accepted by the voucher receiver to
// another voucher store instead of keeping them locally, e.g. the
// orchestrator's FDO owner (POST <url> with the voucher as PEM text, HTTP
// Digest or Basic auth). The receiving store then owns the voucher (and TO0).
type VoucherForwardConfig struct {
	URL           string        `yaml:"url"` // empty = store locally
	Username      string        `yaml:"username"`
	Password      string        `yaml:"password"`
	UploadingUser string        `yaml:"uploading_user"` // sent as Uploading-User header (FDO owner audit); default "voucher-receiver"
	FDO11Only     bool          `yaml:"fdo11_only"`     // refuse vouchers whose format is not FDO 1.1 (protocol 101) before forwarding
	Timeout       time.Duration `yaml:"timeout"`
}

// receiverStore is the voucher receiver's VoucherStore: it checks a pushed
// voucher (entry signatures, owner key, trusted manufacturer), then forwards it
// or stores it in the voucher directory. Rejections are *transfer.PushError so
// the sender gets 400/403/409/502 instead of 500.
type receiverStore struct {
	*PullVoucherStore
	cfg       VoucherReceiverConfig
	ownerFPs  map[string]bool // hex FDO fingerprints of our owner keys
	trusted   *TrustedKeyStore
	forwarder func(ctx context.Context, pemText []byte) error
}

func reject(status int, format string, args ...any) error {
	return &transfer.PushError{StatusCode: status, Body: fmt.Sprintf(format, args...)}
}

// Save implements transfer.VoucherStore.
func (s *receiverStore) Save(ctx context.Context, data *transfer.VoucherData) (string, error) {
	ov := data.Voucher
	if ov == nil {
		return "", reject(http.StatusBadRequest, "missing voucher")
	}
	if err := ov.VerifyEntries(); err != nil {
		return "", reject(http.StatusBadRequest, "voucher entry chain invalid: %v", err)
	}
	if s.cfg.ValidateOwnership {
		owner, err := ov.OwnerPublicKey()
		if err != nil {
			return "", reject(http.StatusBadRequest, "voucher owner key: %v", err)
		}
		fp, err := did.FingerprintFDO(owner)
		if err != nil || !s.ownerFPs[hex.EncodeToString(fp)] {
			return "", reject(http.StatusForbidden, "voucher is not signed over to this owner")
		}
	}
	if s.cfg.RequireTrustedPreviousOwner {
		prev := ov.Header.Val.ManufacturerKey
		if n := len(ov.Entries); n >= 2 {
			prev = ov.Entries[n-2].Payload.Val.PublicKey
		}
		k, err := s.trusted.LookupProtocolKey(ctx, prev)
		if err != nil {
			return "", fmt.Errorf("trusted key lookup: %w", err)
		}
		if k == nil {
			return "", reject(http.StatusForbidden, "voucher was not signed over by a trusted supplier")
		}
		slog.Info("voucher receiver: signed over by a trusted supplier", "guid", data.GUID, "supplier", k.Name)
	}
	if s.cfg.RequireTrustedManufacturer {
		k, err := s.trusted.LookupProtocolKey(ctx, ov.Header.Val.ManufacturerKey)
		if err != nil {
			return "", fmt.Errorf("trusted key lookup: %w", err)
		}
		if k == nil {
			return "", reject(http.StatusForbidden, "voucher manufacturer key is not trusted")
		}
		slog.Info("voucher receiver: trusted manufacturer", "guid", data.GUID, "manufacturer", k.Name)
	}
	if s.forwarder == nil {
		return s.PullVoucherStore.Save(ctx, data)
	}
	if s.cfg.Forward.FDO11Only && ov.Version != 101 {
		return "", reject(http.StatusBadRequest, "voucher format version %d not accepted: the orchestrator voucher store takes FDO 1.1 (101) vouchers", ov.Version)
	}
	// No trailing newline: the Java FDO owner's PEM fix-up (VoucherUtils.formatPemStringWithLineBreaks)
	// corrupts the base64 when the text ends with a newline after the footer.
	if err := s.forwarder(ctx, bytes.TrimSpace(fdo.FormatVoucherCBORToPEM(data.Raw))); err != nil {
		return "", err
	}
	return "forwarded:" + s.cfg.Forward.URL, nil
}

// newVoucherForwarder returns a function that POSTs PEM text to cfg.URL and
// maps the store's answer to a *transfer.PushError for the sender.
func newVoucherForwarder(cfg VoucherForwardConfig) func(ctx context.Context, pemText []byte) error {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	user := cfg.UploadingUser
	if user == "" {
		user = "voucher-receiver"
	}
	return func(ctx context.Context, pemText []byte) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		status, body, err := postWithAuth(ctx, cfg.URL, cfg.Username, cfg.Password, "text/plain", pemText,
			map[string]string{"Uploading-User": user})
		if err != nil {
			return reject(http.StatusServiceUnavailable, "voucher store unreachable")
		}
		msg := strings.TrimSpace(string(body))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		switch {
		case status >= 200 && status < 300:
			slog.Info("voucher receiver: voucher forwarded", "url", cfg.URL, "status", status)
			return nil
		case status == http.StatusBadRequest, status == http.StatusConflict, status == http.StatusRequestEntityTooLarge:
			return reject(status, "voucher store rejected the voucher: %s", msg)
		case status == http.StatusUnauthorized, status == http.StatusForbidden:
			slog.Error("voucher receiver: forward credentials refused", "url", cfg.URL, "status", status)
			return reject(http.StatusBadGateway, "voucher store refused the receiver's credentials")
		default:
			slog.Error("voucher receiver: forward failed", "url", cfg.URL, "status", status, "body", msg)
			return reject(http.StatusServiceUnavailable, "voucher store error (HTTP %d)", status)
		}
	}
}

// postWithAuth POSTs body, answering a Basic/Digest challenge if credentials are set.
func postWithAuth(ctx context.Context, url, user, pass, contentType string, body []byte, headers map[string]string) (int, []byte, error) {
	do := func(auth string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", contentType)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		return http.DefaultClient.Do(req)
	}
	resp, err := do("")
	if err != nil {
		return 0, nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && user != "" {
		chal := resp.Header.Get("WWW-Authenticate")
		_ = resp.Body.Close()
		if resp, err = do(basicOrDigest(chal, user, pass, http.MethodPost, url)); err != nil {
			return 0, nil, err
		}
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, b, err
}

// ownerKeyFingerprints returns the hex FDO fingerprints of the owner keys in the database.
func ownerKeyFingerprints(ctx context.Context, keys func(context.Context, protocol.KeyType, int) (crypto.Signer, error)) map[string]bool {
	fps := map[string]bool{}
	for _, kt := range []struct {
		t    protocol.KeyType
		bits int
	}{
		{protocol.Secp256r1KeyType, 0}, {protocol.Secp384r1KeyType, 0},
		{protocol.Rsa2048RestrKeyType, 2048}, {protocol.RsaPkcsKeyType, 2048}, {protocol.RsaPkcsKeyType, 3072},
		{protocol.RsaPssKeyType, 2048}, {protocol.RsaPssKeyType, 3072},
	} {
		k, err := keys(ctx, kt.t, kt.bits)
		if err != nil || k == nil {
			continue
		}
		if fp, err := did.FingerprintFDO(k.Public()); err == nil {
			fps[hex.EncodeToString(fp)] = true
		}
	}
	return fps
}
