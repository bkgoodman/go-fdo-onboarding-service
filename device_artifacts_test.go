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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fido-device-onboard/go-fdo/fsim"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

func TestArtifacts_DownloadVerifyCacheAndApply(t *testing.T) {
	uki := []byte("MZ...fake-uki")
	sum := sha256.Sum256(uki)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write(uki)
	}))
	defer srv.Close()
	cfg := DeviceConfigProviderConfig{URL: srv.URL, Token: "tok"}
	dir := t.TempDir()
	art := RemoteArtifact{FSIM: "bmo", MIME: "application/x-uefi-image", Name: "../../ubuntu.efi", URL: srv.URL + "/a", SHA256: hex.EncodeToString(sum[:])}
	fc := &FSIMConfig{BMOFile: "old.efi"}
	if err := applyWait(t, cfg, dir, fc, []RemoteArtifact{art}); err != nil {
		t.Fatal(err)
	}
	if fc.BMOFile != "" || len(fc.BMOFiles) != 1 || !strings.HasPrefix(fc.BMOFiles[0], "application/x-uefi-image:"+dir) || !strings.HasSuffix(fc.BMOFiles[0], "/ubuntu.efi") {
		t.Fatalf("bmo files: %v", fc.BMOFiles)
	}
	got, _ := os.ReadFile(strings.TrimPrefix(fc.BMOFiles[0], "application/x-uefi-image:"))
	if string(got) != string(uki) {
		t.Fatal("cached content differs")
	}
	// second use comes from the cache
	if err := applyWait(t, cfg, dir, &FSIMConfig{}, []RemoteArtifact{art}); err != nil || hits != 1 {
		t.Fatalf("expected cache hit (downloads=%d, err=%v)", hits, err)
	}
}

func TestArtifacts_RejectsBadHashAndFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("tampered")) }))
	defer srv.Close()
	cfg := DeviceConfigProviderConfig{URL: srv.URL}
	bad := RemoteArtifact{FSIM: "payload", MIME: "application/x-iso9660-image", Name: "x.iso", URL: srv.URL, SHA256: strings.Repeat("00", 32)}
	if _, err := fetchArtifact(context.Background(), cfg, t.TempDir(), bad); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("want sha256 mismatch, got %v", err)
	}
	for _, a := range []RemoteArtifact{{FSIM: "bmo", URL: srv.URL}, {FSIM: "other", MIME: "a/b", URL: srv.URL}, {FSIM: "bmo", MIME: "a:b", URL: srv.URL}} {
		if err := applyWait(t, cfg, t.TempDir(), &FSIMConfig{}, []RemoteArtifact{a}); err == nil {
			t.Errorf("expected rejection: %+v", a)
		}
	}
}

func TestProviderLogHandler_Forwards(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/01000000000000000000000000000000/log") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	h := providerLogHandler{cfg: DeviceConfigProviderConfig{URL: srv.URL}, guid: protocol.GUID{1}}
	if ok, _, _ := h.AcceptLog("text/plain", "install.log", 10, "text/plain"); !ok {
		t.Fatal("log should be accepted")
	}
	if err := h.HandleLog(context.Background(), "application/x-iso9660-image", "ubuntu.iso", &fsim.PayloadLogInfo{Data: []byte("hello"), Source: "installer"}); err != nil {
		t.Fatal(err)
	}
	if got["source"] != "installer" || got["data"] != base64.StdEncoding.EncodeToString([]byte("hello")) {
		t.Fatalf("forwarded: %v", got)
	}
}

func TestArtifacts_CacheKeyReuse(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("iso-bytes"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	a := RemoteArtifact{FSIM: "payload", MIME: "application/x-iso9660-image", Name: "u.iso", URL: srv.URL, CacheKey: "catalog:1234"}
	for i := 0; i < 2; i++ {
		if err := applyWait(t, DeviceConfigProviderConfig{}, dir, &FSIMConfig{}, []RemoteArtifact{a}); err != nil {
			t.Fatal(err)
		}
	}
	if hits != 1 {
		t.Fatalf("cache_key should avoid the second download (downloads=%d)", hits)
	}
}

// applyWait calls applyRemoteArtifacts until background downloads have finished.
func applyWait(t *testing.T, cfg DeviceConfigProviderConfig, dir string, fc *FSIMConfig, arts []RemoteArtifact) error {
	t.Helper()
	for i := 0; i < 100; i++ {
		err := applyRemoteArtifacts(cfg, dir, fc, arts)
		if !errors.Is(err, errArtifactsNotReady) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errArtifactsNotReady
}

func TestArtifacts_NotReadyDoesNotBlock(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte("big-iso"))
	}))
	defer srv.Close()
	defer close(release)
	a := RemoteArtifact{FSIM: "payload", MIME: "application/x-iso9660-image", Name: "slow.iso", URL: srv.URL, CacheKey: "slow"}
	start := time.Now()
	err := applyRemoteArtifacts(DeviceConfigProviderConfig{}, t.TempDir(), &FSIMConfig{}, []RemoteArtifact{a})
	if !errors.Is(err, errArtifactsNotReady) || time.Since(start) > time.Second {
		t.Fatalf("expected immediate not-ready, got %v after %v", err, time.Since(start))
	}
}

// nbd artifacts are downloaded like payloads, then held back until the NBD sidecar has written
// the descriptor, which is sent instead of the file.
func TestApplyRemoteArtifactsNBD(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("iso-bytes")) }))
	defer srv.Close()
	dir := t.TempDir()
	a := RemoteArtifact{FSIM: "nbd", MIME: "application/x-iso9660-image", Name: "s.iso", URL: srv.URL, CacheKey: "catalog:nbd1"}
	var err error
	for i := 0; i < 200; i++ { // wait for the background download
		err = applyRemoteArtifacts(DeviceConfigProviderConfig{}, dir, &FSIMConfig{}, []RemoteArtifact{a})
		if err != nil && strings.Contains(err.Error(), "nbd export") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == nil || !errors.Is(err, errArtifactsNotReady) || !strings.Contains(err.Error(), "nbd export") {
		t.Fatalf("want not ready (nbd export), got %v", err)
	}
	path, _, _ := artifactPath(dir, a)
	if req, _ := os.ReadFile(filepath.Join(filepath.Dir(path), "nbd.request")); string(req) != "s.iso" {
		t.Fatalf("nbd.request = %q", req)
	}
	desc := []byte(`{"server":"192.0.2.1","export":"k"}`)
	_ = os.WriteFile(filepath.Join(filepath.Dir(path), "nbd.json"), desc, 0o644)
	fc := &FSIMConfig{}
	if err := applyRemoteArtifacts(DeviceConfigProviderConfig{}, dir, fc, []RemoteArtifact{a}); err != nil {
		t.Fatal(err)
	}
	if len(fc.PayloadFiles) != 0 || len(fc.InlinePayloads) != 1 || fc.InlinePayloads[0].MIME != nbdMediaMIME || string(fc.InlinePayloads[0].Data) != string(desc) || fc.InlinePayloads[0].Name != "s.iso.nbd.json" {
		t.Fatalf("descriptor not sent instead of the file: %+v", fc)
	}
}

// The SHA-256 of a downloaded artifact is recorded next to it, so a TO2 request never has to
// hash the whole file for payload-begin / image-begin.
func TestArtifacts_DownloadRecordsSHA256(t *testing.T) {
	content := []byte("iso-bytes-to-hash")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(content) }))
	defer srv.Close()
	dir := t.TempDir()
	a := RemoteArtifact{FSIM: "payload", MIME: "application/x-iso9660-image", Name: "h.iso", URL: srv.URL, CacheKey: "catalog:hash1"}
	fc := &FSIMConfig{}
	if err := applyWait(t, DeviceConfigProviderConfig{}, dir, fc, []RemoteArtifact{a}); err != nil {
		t.Fatal(err)
	}
	path, _, _ := artifactPath(dir, a)
	want := sha256.Sum256(content)
	if got := cachedSHA256(path); !bytes.Equal(got, want[:]) {
		t.Fatalf("recorded sha256 = %x, want %x", got, want)
	}
}

// A file cached before hashes were recorded: prefetch (waitHash) reports it pending until the
// background hash is written; a TO2 request (applyRemoteArtifacts) does not wait for it. A record
// older than the file is ignored.
func TestArtifacts_HashForExistingCacheEntry(t *testing.T) {
	content := []byte("cached-before-hashes")
	dir := t.TempDir()
	a := RemoteArtifact{FSIM: "bmo", MIME: "application/efi", Name: "u.efi", URL: "http://unused.invalid/", CacheKey: "catalog:old"}
	path, _, _ := artifactPath(dir, a)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	fc := &FSIMConfig{}
	if err := applyRemoteArtifacts(DeviceConfigProviderConfig{}, dir, fc, []RemoteArtifact{a}); err != nil || len(fc.BMOFiles) != 1 {
		t.Fatalf("TO2 path must not wait for the hash: err=%v files=%v", err, fc.BMOFiles)
	}
	var pending []string
	for i := 0; i < 200; i++ {
		var err error
		if pending, err = prefetchArtifacts(DeviceConfigProviderConfig{}, dir, []RemoteArtifact{a}, true); err != nil {
			t.Fatal(err)
		}
		if len(pending) == 0 {
			break
		}
		if !strings.Contains(pending[0], "(sha256)") {
			t.Fatalf("unexpected pending %v", pending)
		}
		time.Sleep(10 * time.Millisecond)
	}
	want := sha256.Sum256(content)
	if len(pending) != 0 || !bytes.Equal(cachedSHA256(path), want[:]) {
		t.Fatalf("hash not recorded: pending=%v sum=%x", pending, cachedSHA256(path))
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(artifactHashFile(path), old, old); err != nil {
		t.Fatal(err)
	}
	if cachedSHA256(path) != nil {
		t.Fatal("a hash record older than the file must be ignored")
	}
}
