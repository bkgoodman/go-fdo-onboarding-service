package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fido-device-onboard/go-fdo/fsim"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

func TestProviderStatusHandler(t *testing.T) {
	var got map[string]any
	var path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	h := providerStatusHandler{cfg: DeviceConfigProviderConfig{URL: srv.URL + "/fdo-config", Token: "tok"}, guid: protocol.GUID{0xab}}
	if err := h.HandleStatus(context.Background(), fsim.StatusReport{Phase: "installing", Done: 3, Total: 10, ETA: 600}); err != nil {
		t.Fatal(err)
	}
	if path != "/fdo-config/ab000000000000000000000000000000/status" || auth != "Bearer tok" || got["phase"] != "installing" {
		t.Fatalf("path=%s auth=%s got=%v", path, auth, got)
	}
	if p, ok := got["progress"].(map[string]any); !ok || p["done"].(float64) != 3 || p["total"].(float64) != 10 {
		t.Fatalf("progress: %v", got["progress"])
	}
	bad := providerStatusHandler{cfg: DeviceConfigProviderConfig{URL: srv.URL + "/x"}}
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	if err := bad.HandleStatus(context.Background(), fsim.StatusReport{Phase: "x"}); err == nil {
		t.Fatal("HTTP 500 must be an error")
	}
}
