// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

type captured struct {
	mu     sync.Mutex
	bodies []WebhookEvent
	auth   []string
}

func newCaptureServer(t *testing.T, status int) (*httptest.Server, *captured) {
	t.Helper()
	c := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b WebhookEvent
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Errorf("bad body: %v", err)
		}
		c.mu.Lock()
		c.bodies = append(c.bodies, b)
		c.auth = append(c.auth, r.Header.Get("Authorization"))
		c.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

func TestEventWebhook_DisabledWithoutURL(t *testing.T) {
	if w := NewEventWebhook(EventWebhookConfig{}, nil); w != nil {
		t.Fatal("expected nil webhook when url is empty")
	}
	var w *EventWebhook // nil receiver must be safe
	w.RecordCredential(protocol.GUID{}, "x", 1, nil)
	w.HandleEvent(context.Background(), fdo.Event{Type: fdo.EventTypeTO2Completed})
	w.Wait()
}

func TestEventWebhook_TO2CompletedCarriesCredentials(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusOK)
	w := NewEventWebhook(EventWebhookConfig{URL: srv.URL, Token: "s3cret"}, nil)
	guid := protocol.GUID{1, 2, 3}
	w.RecordCredential(guid, "device_info", 5, []byte(`{"ip_address":"10.0.0.5"}`))
	w.HandleEvent(context.Background(), fdo.Event{Type: fdo.EventTypeTO2Completed, GUID: &guid, Timestamp: time.Now(), ProtocolVersion: 200})
	w.Wait()

	if len(c.bodies) != 1 {
		t.Fatalf("expected 1 delivery, got %d", len(c.bodies))
	}
	b := c.bodies[0]
	if b.Event != fdo.EventTypeTO2Completed.String() || b.GUID != guid.String() || b.ProtocolVersion != 200 {
		t.Errorf("unexpected body: %+v", b)
	}
	if len(b.Credentials) != 1 || b.Credentials[0].ID != "device_info" || b.Credentials[0].Type != 5 {
		t.Errorf("credentials not carried: %+v", b.Credentials)
	}
	if c.auth[0] != "Bearer s3cret" {
		t.Errorf("bearer token not sent: %q", c.auth[0])
	}
	// credentials are consumed once delivered
	w.HandleEvent(context.Background(), fdo.Event{Type: fdo.EventTypeTO2Completed, GUID: &guid})
	w.Wait()
	if len(c.bodies[1].Credentials) != 0 {
		t.Errorf("credentials should not be resent: %+v", c.bodies[1].Credentials)
	}
}

func TestEventWebhook_UnselectedEventNotSent(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusOK)
	w := NewEventWebhook(EventWebhookConfig{URL: srv.URL}, nil)
	w.HandleEvent(context.Background(), fdo.Event{Type: fdo.EventTypeTO2Started})
	w.Wait()
	if len(c.bodies) != 0 {
		t.Fatalf("TO2 Started is not in the default event list, got %d deliveries", len(c.bodies))
	}
}

func TestEventWebhook_FailedEventCarriesError(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusOK)
	w := NewEventWebhook(EventWebhookConfig{URL: srv.URL, Events: []string{fdo.EventTypeTO2Failed.String()}}, nil)
	guid := protocol.GUID{9}
	w.HandleEvent(context.Background(), fdo.Event{Type: fdo.EventTypeTO2Failed, GUID: &guid, Error: errors.New("bad nonce")})
	w.Wait()
	if len(c.bodies) != 1 || c.bodies[0].Error != "bad nonce" {
		t.Fatalf("expected error to be carried: %+v", c.bodies)
	}
}

func TestEventWebhook_Non2xxIsError(t *testing.T) {
	srv, _ := newCaptureServer(t, http.StatusUnauthorized)
	w := NewEventWebhook(EventWebhookConfig{URL: srv.URL}, nil)
	if err := w.post(context.Background(), WebhookEvent{Event: "x"}); err == nil {
		t.Fatal("expected error for HTTP 401")
	}
}
