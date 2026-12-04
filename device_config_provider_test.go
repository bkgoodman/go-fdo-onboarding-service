// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fido-device-onboard/go-fdo/protocol"
)

func TestDeviceConfigProvider_DisabledWithoutURL(t *testing.T) {
	rc, err := fetchRemoteDeviceConfig(context.Background(), DeviceConfigProviderConfig{}, protocol.GUID{})
	if rc != nil || err != nil {
		t.Fatalf("expected nil,nil got %v,%v", rc, err)
	}
}

func TestDeviceConfigProvider_MergesPayloadsAndLists(t *testing.T) {
	guid := protocol.GUID{0xd8, 0x32}
	keys := "ssh-ed25519 AAAAC3Nza admin@laptop\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/d8320000000000000000000000000000") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"sysconfig":["hostname=h1"],"payloads":[{"mime":"application/vnd.fdo.ssh-authorized-keys","name":"authorized_keys","data":"` +
			base64.StdEncoding.EncodeToString([]byte(keys)) + `"}]}`))
	}))
	defer srv.Close()

	rc, err := fetchRemoteDeviceConfig(context.Background(), DeviceConfigProviderConfig{URL: srv.URL + "/fdo-config", Token: "tok"}, guid)
	if err != nil || rc == nil {
		t.Fatalf("fetch: %v %v", rc, err)
	}
	cfg := &FSIMConfig{Sysconfig: []string{"a=b"}}
	if err := applyRemoteDeviceConfig(cfg, rc); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sysconfig) != 2 || cfg.Sysconfig[1] != "hostname=h1" {
		t.Errorf("sysconfig not appended: %v", cfg.Sysconfig)
	}
	if len(cfg.InlinePayloads) != 1 || cfg.InlinePayloads[0].MIME != "application/vnd.fdo.ssh-authorized-keys" || string(cfg.InlinePayloads[0].Data) != keys {
		t.Errorf("payload not merged: %+v", cfg.InlinePayloads)
	}
}

func TestDeviceConfigProvider_WrongTokenIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer srv.Close()
	if _, err := fetchRemoteDeviceConfig(context.Background(), DeviceConfigProviderConfig{URL: srv.URL, Token: "bad"}, protocol.GUID{}); err == nil {
		t.Fatal("expected error for HTTP 401")
	}
}

func TestDeviceConfigProvider_NotFoundIsNoConfig(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	rc, err := fetchRemoteDeviceConfig(context.Background(), DeviceConfigProviderConfig{URL: srv.URL}, protocol.GUID{})
	if rc != nil || err != nil {
		t.Fatalf("expected nil,nil for 404, got %v,%v", rc, err)
	}
}

func TestDeviceConfigProvider_BadPayloadRejected(t *testing.T) {
	cfg := &FSIMConfig{}
	rc := &RemoteDeviceConfig{}
	rc.Payloads = append(rc.Payloads, struct {
		MIME string `json:"mime"`
		Name string `json:"name"`
		Data string `json:"data"`
	}{MIME: "x/y", Data: "!!not-base64!!"})
	if err := applyRemoteDeviceConfig(cfg, rc); err == nil {
		t.Fatal("expected bad base64 to be rejected")
	}
	rc.Payloads[0].MIME, rc.Payloads[0].Data = "", ""
	if err := applyRemoteDeviceConfig(cfg, rc); err == nil {
		t.Fatal("expected missing mime to be rejected")
	}
}

func TestEnrollViaProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/enroll") || r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"data":"` + base64.StdEncoding.EncodeToString([]byte("CERTPEM")) + `","metadata":{"cert_format":"pem"}}`))
	}))
	defer srv.Close()
	data, md, err := enrollViaProvider(context.Background(), DeviceConfigProviderConfig{URL: srv.URL, Token: "tok"}, protocol.GUID{1}, "device-mtls-cert", 3, []byte("CSR"), nil)
	if err != nil || string(data) != "CERTPEM" || md["cert_format"] != "pem" {
		t.Fatalf("got %q %v %v", data, md, err)
	}
	if _, _, err := enrollViaProvider(context.Background(), DeviceConfigProviderConfig{URL: srv.URL, Token: "wrong"}, protocol.GUID{1}, "x", 3, []byte("CSR"), nil); err == nil {
		t.Fatal("expected error with wrong token")
	}
}

func TestDeviceConfigProvider_BMO(t *testing.T) {
	cfg := &FSIMConfig{BMOFile: "local.efi", BMOMetaSigner: "/keys/signer.pem"}
	rc := &RemoteDeviceConfig{
		BMOFiles:         []string{"meta:https://images.example/ubuntu.meta"},
		BMOMetaSignerPEM: "-----BEGIN PUBLIC KEY-----\nX\n-----END PUBLIC KEY-----\n",
	}
	if err := applyRemoteDeviceConfig(cfg, rc); err != nil {
		t.Fatal(err)
	}
	if cfg.BMOFile != "" || len(cfg.BMOFiles) != 1 || cfg.BMOMetaSigner != "" || len(cfg.BMOMetaSignerPEM) == 0 {
		t.Fatalf("provider BMO not applied: %+v", cfg)
	}
	bad := &RemoteDeviceConfig{BMOFiles: []string{"application/efi:/etc/passwd"}}
	if err := applyRemoteDeviceConfig(&FSIMConfig{}, bad); err == nil {
		t.Fatal("inline BMO file from provider must be rejected")
	}
}
