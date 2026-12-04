// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fido-device-onboard/go-fdo/fsim"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

// RemoteArtifact is a file the device config provider wants delivered inline (fdo.bmo image or
// fdo.payload), fetched by this service from URL and cached on local disk.
type RemoteArtifact struct {
	FSIM   string `json:"fsim"`   // "bmo" or "payload"
	MIME   string `json:"mime"`   // image/payload MIME type, e.g. application/x-uefi-image
	Name   string `json:"name"`   // file name presented to the device
	URL    string `json:"url"`    // fetched with the provider token
	SHA256 string `json:"sha256"` // optional hex; verified and used as cache key
	// CacheKey identifies immutable content when no sha256 is known (e.g. a catalog binary id);
	// a cached file with the same key is reused.
	CacheKey string `json:"cache_key"`
}

func safeName(n string) string {
	n = filepath.Base(n)
	if n == "." || n == "/" || n == "" || strings.ContainsAny(n, `\:`) {
		return "artifact"
	}
	return n
}

// fetchArtifact returns a local path holding the artifact, downloading it if it is not cached.
func fetchArtifact(ctx context.Context, cfg DeviceConfigProviderConfig, cacheDir string, a RemoteArtifact) (string, error) {
	key := strings.ToLower(a.SHA256)
	if key == "" && a.CacheKey != "" {
		h := sha256.Sum256([]byte(a.CacheKey))
		key = "key-" + hex.EncodeToString(h[:16])
	}
	if key == "" {
		h := sha256.Sum256([]byte(a.URL))
		key = "url-" + hex.EncodeToString(h[:8])
	} else if a.SHA256 != "" {
		if b, err := hex.DecodeString(key); err != nil || len(b) != 32 {
			return "", fmt.Errorf("artifact %q: bad sha256", a.Name)
		}
	}
	dir := filepath.Join(cacheDir, key)
	path := filepath.Join(dir, safeName(a.Name))
	if st, err := os.Stat(path); err == nil && st.Size() > 0 && (a.SHA256 != "" || a.CacheKey != "") {
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return "", err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("artifact %q: %w", a.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("artifact %q: HTTP %d", a.Name, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), resp.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("artifact %q: download: %w", a.Name, err)
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); a.SHA256 != "" && got != strings.ToLower(a.SHA256) {
		return "", fmt.Errorf("artifact %q: sha256 mismatch (got %s)", a.Name, got)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	log.Printf("Artifact cached: %s (%d bytes) -> %s", a.Name, n, path)
	return path, nil
}

// applyRemoteArtifacts downloads the provider's artifacts and adds them to cfg as inline BMO
// images / payload files.
func applyRemoteArtifacts(ctx context.Context, cfg DeviceConfigProviderConfig, cacheDir string, fc *FSIMConfig, arts []RemoteArtifact) error {
	for _, a := range arts {
		if a.MIME == "" || strings.Contains(a.MIME, ":") || a.URL == "" {
			return fmt.Errorf("artifact %q: mime and url are required", a.Name)
		}
		path, err := fetchArtifact(ctx, cfg, cacheDir, a)
		if err != nil {
			return err
		}
		switch a.FSIM {
		case "bmo":
			fc.BMOFile = ""
			fc.BMOFiles = append(fc.BMOFiles, a.MIME+":"+path)
		case "payload":
			fc.PayloadFiles = append(fc.PayloadFiles, a.MIME+":"+path)
		default:
			return fmt.Errorf("artifact %q: fsim must be bmo or payload", a.Name)
		}
	}
	return nil
}

// providerLogHandler forwards device diagnostic logs (fdo.payload *-log) to the provider:
// POST <url>/<guid>/log.
type providerLogHandler struct {
	cfg  DeviceConfigProviderConfig
	guid protocol.GUID
}

func (h providerLogHandler) AcceptLog(_, _ string, _ uint64, _ string) (bool, int, string) {
	return true, 0, ""
}

func (h providerLogHandler) HandleLog(_ context.Context, mimeType, name string, li *fsim.PayloadLogInfo) error {
	body, err := json.Marshal(map[string]any{
		"payload_mime": mimeType, "payload_name": name, "content_type": li.ContentType, "source": li.Source,
		"truncated": li.Truncated, "standalone": li.Standalone, "phase": li.Phase, "outcome": li.Outcome,
		"outcome_message": li.OutcomeMessage, "data": base64.StdEncoding.EncodeToString(li.Data),
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // the TO2 ctx may be gone
	defer cancel()
	url := strings.TrimRight(h.cfg.URL, "/") + "/" + hex.EncodeToString(h.guid[:]) + "/log"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.cfg.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("log upload to provider: HTTP %d", resp.StatusCode)
	}
	log.Printf("Payload log forwarded: %s (%d bytes)", name, len(li.Data))
	return nil
}
