// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"crypto/md5" //nolint:gosec // HTTP Digest (RFC 2617) requires MD5; used only for authentication to the voucher store
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

// VoucherSourceConfig configures an external voucher store consulted when a device's
// voucher is neither in the local database nor in voucher_dir (e.g. the orchestrator's
// voucher store, so several FDO services can share one set of vouchers).
type VoucherSourceConfig struct {
	URL      string        `yaml:"url"`       // GET <url>/<guid>; empty = disabled
	GUIDForm string        `yaml:"guid_form"` // "hex" (default) or "uuid" (8-4-4-4-12)
	Username string        `yaml:"username"`  // HTTP Digest or Basic credentials (optional)
	Password string        `yaml:"password"`
	Timeout  time.Duration `yaml:"timeout"`
}

func guidString(g protocol.GUID, form string) string {
	h := hex.EncodeToString(g[:])
	if form == "uuid" {
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}
	return h
}

// SourceVoucherInfo is optional metadata the voucher store returned with the voucher.
type SourceVoucherInfo struct {
	Serial string // e.g. service tag ("serviceTag" / "serial")
	Model  string // e.g. "deviceType" / "model"
}

// fetchVoucherFromSource returns fdo.ErrNotFound if the store has no voucher for guid.
// The response may be the voucher (PEM or CBOR) or JSON with a "voucher" text field.
func fetchVoucherFromSource(ctx context.Context, cfg VoucherSourceConfig, guid protocol.GUID) (*fdo.Voucher, error) {
	v, _, err := fetchVoucherAndInfoFromSource(ctx, cfg, guid)
	return v, err
}

// fetchVoucherAndInfoFromSource is fetchVoucherFromSource plus the store's metadata.
func fetchVoucherAndInfoFromSource(ctx context.Context, cfg VoucherSourceConfig, guid protocol.GUID) (*fdo.Voucher, SourceVoucherInfo, error) {
	var info SourceVoucherInfo
	if cfg.URL == "" {
		return nil, info, fdo.ErrNotFound
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	url := strings.TrimRight(cfg.URL, "/") + "/" + guidString(guid, cfg.GUIDForm)
	body, status, err := getWithAuth(ctx, url, cfg.Username, cfg.Password)
	if err != nil {
		return nil, info, fmt.Errorf("voucher source: %w", err)
	}
	if status == http.StatusNotFound {
		return nil, info, fdo.ErrNotFound
	}
	if status != http.StatusOK {
		return nil, info, fmt.Errorf("voucher source returned HTTP %d", status)
	}
	text := string(body)
	var js map[string]any
	if json.Unmarshal(body, &js) == nil {
		for _, k := range []string{"voucher", "voucherData", "data", "ownershipVoucher"} {
			if v, ok := js[k].(string); ok && v != "" {
				text = v
				break
			}
		}
		for _, k := range []string{"serviceTag", "serial"} {
			if v, ok := js[k].(string); ok && v != "" {
				info.Serial = v
				break
			}
		}
		for _, k := range []string{"deviceType", "model"} {
			if v, ok := js[k].(string); ok && v != "" {
				info.Model = v
				break
			}
		}
	}
	text = strings.Replace(text, "FDO OWNERSHIP VOUCHER", "OWNERSHIP VOUCHER", 2)
	v, err := fdo.ParseVoucherString(text)
	return v, info, err
}

func getWithAuth(ctx context.Context, url, user, pass string) ([]byte, int, error) {
	do := func(auth string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		return http.DefaultClient.Do(req)
	}
	resp, err := do("")
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode == http.StatusUnauthorized && user != "" {
		chal := resp.Header.Get("WWW-Authenticate")
		_ = resp.Body.Close()
		auth := basicOrDigest(chal, user, pass, http.MethodGet, url)
		if resp, err = do(auth); err != nil {
			return nil, 0, err
		}
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

// basicOrDigest builds an Authorization header for a Basic or Digest (RFC 2617, MD5, qop=auth) challenge.
func basicOrDigest(chal, user, pass, method, rawURL string) string {
	if !strings.HasPrefix(strings.ToLower(chal), "digest ") {
		req, _ := http.NewRequest(method, rawURL, nil)
		req.SetBasicAuth(user, pass)
		return req.Header.Get("Authorization")
	}
	p := map[string]string{}
	for _, part := range strings.Split(chal[len("Digest "):], ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			p[kv[0]] = strings.Trim(kv[1], `"`)
		}
	}
	uri := rawURL
	if i := strings.Index(rawURL, "://"); i >= 0 {
		if j := strings.Index(rawURL[i+3:], "/"); j >= 0 {
			uri = rawURL[i+3+j:]
		}
	}
	md := func(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) } //nolint:gosec
	cb := make([]byte, 8)
	_, _ = rand.Read(cb)
	cnonce := hex.EncodeToString(cb)
	ha1 := md(user + ":" + p["realm"] + ":" + pass)
	ha2 := md(method + ":" + uri)
	resp := md(ha1 + ":" + p["nonce"] + ":00000001:" + cnonce + ":auth:" + ha2)
	h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", qop=auth, nc=00000001, cnonce="%s", response="%s"`,
		user, p["realm"], p["nonce"], uri, cnonce, resp)
	if o := p["opaque"]; o != "" {
		h += fmt.Sprintf(`, opaque="%s"`, o)
	}
	return h
}
