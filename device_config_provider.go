// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fido-device-onboard/go-fdo/protocol"
)

// DeviceConfigProviderConfig configures the optional device config source: at TO2 the
// service asks an external management service for per-device FSIM settings, which are
// merged on top of the file-based (device → group → global) configuration.
type DeviceConfigProviderConfig struct {
	URL      string        `yaml:"url"`       // base URL; GET <url>/<guid hex>. Empty = disabled
	Token    string        `yaml:"token"`     // sent as "Authorization: Bearer <token>" if set
	Timeout  time.Duration `yaml:"timeout"`   // per request; default 10s
	CacheDir string        `yaml:"cache_dir"` // artifact cache; default <database dir>/artifacts
	// OwnerStatus: also send this service's own status reports (device connected, transfer
	// progress, delivered) to <url>/<guid>/status with "source": "owner" (owner_status.go).
	OwnerStatus bool `yaml:"owner_status"`
}

// InlinePayload is an fdo.payload item supplied by the config provider (not a file).
type InlinePayload struct {
	MIME string
	Name string
	Data []byte
}

// RemoteDeviceConfig is the JSON the provider returns. All fields are optional; list
// fields are appended to the file-based configuration.
type RemoteDeviceConfig struct {
	Sysconfig      []string `json:"sysconfig"`
	Credentials    []string `json:"credentials"`
	PubkeyRequests []string `json:"pubkey_requests"`
	// BMO (fdo.bmo): URL or meta-URL delivery only ("type:url:URL", "meta:URL"); inline files are
	// not accepted from the provider. Replaces the file-based BMO settings when present.
	BMOFiles         []string         `json:"bmo_files"`
	BMOExpectedHash  string           `json:"bmo_expected_hash"`   // hex SHA-256 of the image (url mode)
	BMOMetaSignerPEM string           `json:"bmo_meta_signer_pem"` // public key that signs meta payloads
	BMOTlsCAPEM      string           `json:"bmo_tls_ca_pem"`      // CA for the image/meta HTTPS server
	Artifacts        []RemoteArtifact `json:"artifacts"`
	TPMQuote         *TPMQuoteConfig  `json:"tpm_quote"` // "Secure onboarding" (fdo.tpm-quote)
	Payloads         []struct {
		MIME string `json:"mime"`
		Name string `json:"name"`
		Data string `json:"data"` // base64
	} `json:"payloads"`
}

// fetchRemoteDeviceConfig returns (nil, nil) when the provider is disabled or has no
// configuration for the device (HTTP 404).
func fetchRemoteDeviceConfig(ctx context.Context, cfg DeviceConfigProviderConfig, guid protocol.GUID) (*RemoteDeviceConfig, error) {
	if cfg.URL == "" {
		return nil, nil
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	url := strings.TrimRight(cfg.URL, "/") + "/" + hex.EncodeToString(guid[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device config provider: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, fmt.Errorf("device config provider returned HTTP %d", resp.StatusCode)
	}
	var rc RemoteDeviceConfig
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 16<<20)).Decode(&rc); err != nil {
		return nil, fmt.Errorf("device config provider: bad JSON: %w", err)
	}
	return &rc, nil
}

// applyRemoteDeviceConfig appends the provider's settings to cfg.
func applyRemoteDeviceConfig(cfg *FSIMConfig, rc *RemoteDeviceConfig) error {
	if rc == nil {
		return nil
	}
	cfg.Sysconfig = append(cfg.Sysconfig, rc.Sysconfig...)
	cfg.Credentials = append(cfg.Credentials, rc.Credentials...)
	cfg.PubkeyRequests = append(cfg.PubkeyRequests, rc.PubkeyRequests...)
	if rc.TPMQuote != nil {
		cfg.TPMQuote = rc.TPMQuote
	}
	if len(rc.BMOFiles) > 0 {
		for _, spec := range rc.BMOFiles {
			parsed, err := parseBMOSpec(spec)
			if err != nil {
				return fmt.Errorf("device config provider: %w", err)
			}
			if parsed.Mode == bmoModeInline {
				return fmt.Errorf("device config provider: inline BMO files are not allowed (%q); use url or meta mode", spec)
			}
		}
		cfg.BMOFile, cfg.BMOFiles = "", rc.BMOFiles
		cfg.BMOExpectedHash, cfg.BMOMetaSigner, cfg.BMOTlsCA = rc.BMOExpectedHash, "", ""
		cfg.BMOMetaSignerPEM, cfg.BMOTlsCAPEM = []byte(rc.BMOMetaSignerPEM), []byte(rc.BMOTlsCAPEM)
	}
	for i, p := range rc.Payloads {
		if p.MIME == "" {
			return fmt.Errorf("device config provider: payload %d has no mime type", i)
		}
		data, err := base64.StdEncoding.DecodeString(p.Data)
		if err != nil {
			return fmt.Errorf("device config provider: payload %d: bad base64: %w", i, err)
		}
		name := p.Name
		if name == "" {
			name = fmt.Sprintf("payload-%d", i)
		}
		cfg.InlinePayloads = append(cfg.InlinePayloads, InlinePayload{MIME: p.MIME, Name: name, Data: data})
	}
	return nil
}

// enrollViaProvider forwards an Enrolled Credentials request (e.g. a CSR) to the provider:
// POST <url>/<guid hex>/enroll {credential_id, credential_type, data (base64), metadata}
// and expects {data (base64), metadata}.
func enrollViaProvider(ctx context.Context, cfg DeviceConfigProviderConfig, guid protocol.GUID, credentialID string, credentialType int, requestData []byte, metadata map[string]any) ([]byte, map[string]any, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := json.Marshal(map[string]any{
		"credential_id": credentialID, "credential_type": credentialType,
		"data": base64.StdEncoding.EncodeToString(requestData), "metadata": metadata,
	})
	if err != nil {
		return nil, nil, err
	}
	url := strings.TrimRight(cfg.URL, "/") + "/" + hex.EncodeToString(guid[:]) + "/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("enrollment provider: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, nil, fmt.Errorf("enrollment provider returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data     string         `json:"data"`
		Metadata map[string]any `json:"metadata"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, nil, fmt.Errorf("enrollment provider: bad JSON: %w", err)
	}
	data, err := base64.StdEncoding.DecodeString(out.Data)
	if err != nil || len(data) == 0 {
		return nil, nil, fmt.Errorf("enrollment provider: bad or empty data")
	}
	return data, out.Metadata, nil
}
