// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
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
	URL     string        `yaml:"url"`     // base URL; GET <url>/<guid hex>. Empty = disabled
	Token   string        `yaml:"token"`   // sent as "Authorization: Bearer <token>" if set
	Timeout time.Duration `yaml:"timeout"` // per request; default 10s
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
	Payloads       []struct {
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
