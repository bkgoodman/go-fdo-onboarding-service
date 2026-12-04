// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

func TestVoucherSource_DisabledAndNotFound(t *testing.T) {
	if _, err := fetchVoucherFromSource(context.Background(), VoucherSourceConfig{}, protocol.GUID{}); err != fdo.ErrNotFound {
		t.Fatalf("disabled: want ErrNotFound, got %v", err)
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := fetchVoucherFromSource(context.Background(), VoucherSourceConfig{URL: srv.URL}, protocol.GUID{}); err != fdo.ErrNotFound {
		t.Fatalf("404: want ErrNotFound, got %v", err)
	}
}

func TestVoucherSource_DigestAuthAndUUIDPath(t *testing.T) {
	var sawDigest bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/01000000-0000-0000-0000-000000000000") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		a := r.Header.Get("Authorization")
		if !strings.HasPrefix(a, "Digest ") {
			w.Header().Set("WWW-Authenticate", `Digest realm="r", nonce="n", qop="auth"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sawDigest = strings.Contains(a, `username="apiUser"`) && strings.Contains(a, `response="`)
		_, _ = w.Write([]byte(`{"voucher":"not a voucher"}`))
	}))
	defer srv.Close()
	_, err := fetchVoucherFromSource(context.Background(), VoucherSourceConfig{URL: srv.URL, GUIDForm: "uuid", Username: "apiUser", Password: "pw"}, protocol.GUID{1})
	if !sawDigest {
		t.Fatal("expected a Digest Authorization retry")
	}
	if err == nil || err == fdo.ErrNotFound {
		t.Fatalf("expected a parse error for a bad voucher, got %v", err)
	}
}

func TestVoucherSource_ServerErrorIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer srv.Close()
	if _, err := fetchVoucherFromSource(context.Background(), VoucherSourceConfig{URL: srv.URL}, protocol.GUID{}); err == nil || err == fdo.ErrNotFound {
		t.Fatalf("want error, got %v", err)
	}
}
