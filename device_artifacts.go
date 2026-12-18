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
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
// errArtifactsNotReady means some artifacts are still downloading in the background.
var errArtifactsNotReady = errors.New("artifacts are still downloading")

// artifactDownloads tracks background downloads by cache path.
var artifactDownloads sync.Map

// artifactPath returns the cache path for an artifact and whether it is already cached.
func artifactPath(cacheDir string, a RemoteArtifact) (string, bool, error) {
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
			return "", false, fmt.Errorf("artifact %q: bad sha256", a.Name)
		}
	}
	path := filepath.Join(cacheDir, key, safeName(a.Name))
	st, err := os.Stat(path)
	return path, err == nil && st.Size() > 0 && (a.SHA256 != "" || a.CacheKey != ""), nil
}

// fetchArtifact returns a local path holding the artifact, downloading it if it is not cached.
func fetchArtifact(ctx context.Context, cfg DeviceConfigProviderConfig, cacheDir string, a RemoteArtifact) (string, error) {
	path, cached, err := artifactPath(cacheDir, a)
	if err != nil || cached {
		return path, err
	}
	dir := filepath.Dir(path)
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
	if err := writeArtifactHash(path, hasher.Sum(nil)); err != nil {
		log.Printf("Artifact %s: cannot record sha256: %v", a.Name, err)
	}
	log.Printf("Artifact cached: %s (%d bytes) -> %s", a.Name, n, path)
	return path, nil
}

// artifactHashFile is the file next to a cached artifact that records its SHA-256 (hex), so the
// fdo.payload / fdo.bmo owner gets the hash for payload-begin / image-begin without reading and
// hashing a multi-GB file inside a TO2 request (that took > 60 s for a 3.9 GB ISO: gateway 504).
func artifactHashFile(path string) string { return path + ".sha256" }

func writeArtifactHash(path string, sum []byte) error {
	return os.WriteFile(artifactHashFile(path), []byte(hex.EncodeToString(sum)+"\n"), 0o644)
}

// cachedSHA256 returns the recorded SHA-256 of a file, or nil when none is recorded or the
// record is older than the file.
func cachedSHA256(path string) []byte {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	hs, err := os.Stat(artifactHashFile(path))
	if err != nil || hs.ModTime().Before(st.ModTime()) {
		return nil
	}
	d, err := os.ReadFile(artifactHashFile(path))
	if err != nil {
		return nil
	}
	sum, err := hex.DecodeString(strings.TrimSpace(string(d)))
	if err != nil || len(sum) != sha256.Size {
		return nil
	}
	return sum
}

// startArtifactHash records the SHA-256 of an already cached file in the background (files
// cached before hashes were recorded), once per path.
func startArtifactHash(path string) {
	key := path + "#sha256"
	if _, busy := artifactDownloads.LoadOrStore(key, true); busy {
		return
	}
	go func() {
		defer artifactDownloads.Delete(key)
		f, err := os.Open(path)
		if err != nil {
			log.Printf("Artifact hash failed: %v", err)
			return
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			log.Printf("Artifact hash failed: %s: %v", path, err)
			return
		}
		if err := writeArtifactHash(path, h.Sum(nil)); err != nil {
			log.Printf("Artifact hash failed: %s: %v", path, err)
			return
		}
		log.Printf("Artifact hash recorded: %s", path)
	}()
}

// applyRemoteArtifacts downloads the provider's artifacts and adds them to cfg as inline BMO
// images / payload files.
// startArtifactDownload downloads an artifact in the background (once per cache path),
// independent of any TO2 request.
func startArtifactDownload(cfg DeviceConfigProviderConfig, cacheDir string, a RemoteArtifact, path string) {
	if _, busy := artifactDownloads.LoadOrStore(path, true); busy {
		return
	}
	go func() {
		defer artifactDownloads.Delete(path)
		if _, err := fetchArtifact(context.Background(), cfg, cacheDir, a); err != nil {
			log.Printf("Artifact background download failed: %v", err)
		}
	}()
}

// prefetchArtifacts starts background downloads for artifacts that are not cached and
// returns the names still pending. Cached files sent inline (bmo, payload) without a recorded
// SHA-256 get it computed in the background; with waitHash they are reported pending until then.
func prefetchArtifacts(cfg DeviceConfigProviderConfig, cacheDir string, arts []RemoteArtifact, waitHash bool) ([]string, error) {
	var pending []string
	for _, a := range arts {
		path, cached, err := artifactPath(cacheDir, a)
		if err != nil {
			return nil, err
		}
		if !cached {
			startArtifactDownload(cfg, cacheDir, a, path)
			pending = append(pending, a.Name)
			continue
		}
		if a.FSIM != "nbd" && cachedSHA256(path) == nil {
			startArtifactHash(path)
			if waitHash {
				pending = append(pending, a.Name+" (sha256)")
			}
		}
		// nbd: once cached, ask the NBD sidecar for the export; pending until its descriptor exists.
		if a.FSIM == "nbd" {
			dir := filepath.Dir(path)
			if d, err := os.ReadFile(filepath.Join(dir, "nbd.json")); err != nil || len(d) == 0 {
				if err := os.WriteFile(filepath.Join(dir, "nbd.request"), []byte(filepath.Base(path)), 0o644); err != nil {
					return nil, fmt.Errorf("artifact %q: nbd request: %w", a.Name, err)
				}
				pending = append(pending, a.Name+" (nbd export)")
			}
		}
	}
	return pending, nil
}

// applyRemoteArtifacts adds the provider's artifacts to fc as inline BMO images / payload
// files. Downloads never run inside a TO2 request: if any artifact is not cached yet, its
// download is started in the background and errArtifactsNotReady is returned (the device
// gets none of them this time, rather than a partial set or a stalled connection).
// nbdMediaMIME is the descriptor of media delivered over NBD (fdo-delivery-nbd.md).
const nbdMediaMIME = "application/vnd.fdo.nbd-media+json"

func applyRemoteArtifacts(cfg DeviceConfigProviderConfig, cacheDir string, fc *FSIMConfig, arts []RemoteArtifact) error {
	for _, a := range arts {
		if a.MIME == "" || strings.Contains(a.MIME, ":") || a.URL == "" {
			return fmt.Errorf("artifact %q: mime and url are required", a.Name)
		}
		if a.FSIM != "bmo" && a.FSIM != "payload" && a.FSIM != "nbd" {
			return fmt.Errorf("artifact %q: fsim must be bmo, payload or nbd", a.Name)
		}
	}
	// A TO2 request does not wait for a missing hash: the owner then hashes the file itself.
	pending, err := prefetchArtifacts(cfg, cacheDir, arts, false)
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		return fmt.Errorf("%w: %s", errArtifactsNotReady, strings.Join(pending, ", "))
	}
	// nbd (fdo-delivery-nbd.md): the NBD sidecar serves the cached file; the device gets its
	// descriptor (<cache>/<key>/nbd.json, written by the sidecar) instead of the file.
	var nbdPending []string
	nbdDesc := map[string][]byte{}
	for _, a := range arts {
		if a.FSIM != "nbd" {
			continue
		}
		path, _, _ := artifactPath(cacheDir, a)
		dir := filepath.Dir(path)
		if d, err := os.ReadFile(filepath.Join(dir, "nbd.json")); err == nil && len(d) > 0 {
			nbdDesc[a.Name] = d
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, "nbd.request"), []byte(filepath.Base(path)), 0o644); err != nil {
			return fmt.Errorf("artifact %q: nbd request: %w", a.Name, err)
		}
		nbdPending = append(nbdPending, a.Name+" (nbd export)")
	}
	if len(nbdPending) > 0 {
		return fmt.Errorf("%w: %s", errArtifactsNotReady, strings.Join(nbdPending, ", "))
	}
	for _, a := range arts {
		path, _, _ := artifactPath(cacheDir, a)
		if a.FSIM == "nbd" {
			fc.InlinePayloads = append(fc.InlinePayloads, InlinePayload{MIME: nbdMediaMIME, Name: safeName(a.Name) + ".nbd.json", Data: nbdDesc[a.Name]})
			continue
		}
		if a.FSIM == "bmo" {
			fc.BMOFile = ""
			fc.BMOFiles = append(fc.BMOFiles, a.MIME+":"+path)
		} else {
			fc.PayloadFiles = append(fc.PayloadFiles, a.MIME+":"+path)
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

// providerStatusHandler forwards device status reports (fdo.payload payload-status) to the
// provider: POST <url>/<guid>/status. Best effort: a failure is logged by the FSIM, the device
// gets no reply either way.
type providerStatusHandler struct {
	cfg  DeviceConfigProviderConfig
	guid protocol.GUID
}

func (h providerStatusHandler) HandleStatus(_ context.Context, s fsim.StatusReport) error {
	m := map[string]any{"phase": s.Phase, "state": s.State, "eta": s.ETA, "message": s.Message, "ref": s.Ref, "received": s.Received}
	if s.Total > 0 {
		m["progress"] = map[string]any{"done": s.Done, "total": s.Total, "unit": s.Unit}
	}
	if err := postProviderStatus(h.cfg, h.guid, m); err != nil {
		return err
	}
	log.Printf("Payload status forwarded: %s %s", s.Phase, s.State)
	return nil
}

// postProviderStatus POSTs one status report (JSON) to <provider url>/<guid>/status.
func postProviderStatus(cfg DeviceConfigProviderConfig, guid protocol.GUID, m map[string]any) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	url := strings.TrimRight(cfg.URL, "/") + "/" + hex.EncodeToString(guid[:]) + "/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("status to provider: HTTP %d", resp.StatusCode)
	}
	return nil
}

// prefetchHandler lets the provider warm the artifact cache for a device ahead of its
// onboarding (e.g. when a BMO image is assigned). Auth: the provider's bearer token.
// Response: {"pending": [names still downloading]}.
func prefetchHandler(token string, ds *DeviceStorageManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token == "" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, err := hex.DecodeString(strings.ReplaceAll(r.PathValue("guid"), "-", ""))
		if err != nil || len(raw) != 16 {
			http.Error(w, "bad guid", http.StatusBadRequest)
			return
		}
		var guid protocol.GUID
		copy(guid[:], raw)
		pending, err := ds.PrefetchArtifacts(r.Context(), guid)
		if err != nil {
			log.Printf("Artifact prefetch for %x: %v", raw, err)
			http.Error(w, "prefetch failed", http.StatusBadGateway)
			return
		}
		if pending == nil {
			pending = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"pending": pending})
	}
}
