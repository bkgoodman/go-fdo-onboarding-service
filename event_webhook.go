// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/protocol"
)

// EventWebhookConfig configures the optional event sink: selected FDO events are
// POSTed as JSON to an external management service (e.g. an inventory system).
type EventWebhookConfig struct {
	URL     string        `yaml:"url"`     // empty = disabled
	Token   string        `yaml:"token"`   // sent as "Authorization: Bearer <token>" if set
	Timeout time.Duration `yaml:"timeout"` // per request; default 10s
	Events  []string      `yaml:"events"`  // event type names; default: TO2 Completed, TO2 Failed
}

// WebhookCredential is a public key / device-info blob the device registered
// through fdo.credentials during the TO2 session.
type WebhookCredential struct {
	ID   string `json:"id"`
	Type int    `json:"type"`
	Data string `json:"data"` // base64
}

// WebhookEvent is the JSON body POSTed to the webhook URL.
type WebhookEvent struct {
	Event           string              `json:"event"`
	Timestamp       time.Time           `json:"timestamp"`
	GUID            string              `json:"guid,omitempty"`
	ProtocolVersion uint16              `json:"protocol_version,omitempty"`
	Error           string              `json:"error,omitempty"`
	Serial          string              `json:"serial,omitempty"`
	Model           string              `json:"model,omitempty"`
	Credentials     []WebhookCredential `json:"credentials,omitempty"`
	Device          map[string]any      `json:"device,omitempty"` // devmod reported by the device in TO2
}

// EventWebhook delivers events to the configured URL.
type EventWebhook struct {
	cfg    EventWebhookConfig
	events map[string]bool
	client *http.Client
	db     *sql.DB // optional; used to look up the serial/model recorded at voucher upload

	mu    sync.Mutex
	creds map[protocol.GUID][]WebhookCredential
	wg    sync.WaitGroup
}

var defaultWebhookEvents = []string{fdo.EventTypeTO2Completed.String(), fdo.EventTypeTO2Failed.String()}

// eventWebhook is set at server start when event_webhook.url is configured.
var eventWebhook *EventWebhook

// NewEventWebhook returns nil if no URL is configured.
func NewEventWebhook(cfg EventWebhookConfig, db *sql.DB) *EventWebhook {
	if cfg.URL == "" {
		return nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	names := cfg.Events
	if len(names) == 0 {
		names = defaultWebhookEvents
	}
	events := make(map[string]bool, len(names))
	for _, n := range names {
		events[n] = true
	}
	return &EventWebhook{
		cfg:    cfg,
		events: events,
		client: &http.Client{Timeout: cfg.Timeout},
		db:     db,
		creds:  make(map[protocol.GUID][]WebhookCredential),
	}
}

// RecordCredential remembers a credential the device registered during TO2 so it
// is included in the TO2 Completed event.
func (w *EventWebhook) RecordCredential(guid protocol.GUID, id string, credType int, data []byte) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.creds[guid] = append(w.creds[guid], WebhookCredential{ID: id, Type: credType, Data: base64.StdEncoding.EncodeToString(data)})
}

// HandleEventWithDevice is HandleEvent plus the device's devmod (OS, arch, modules, ...).
func (w *EventWebhook) HandleEventWithDevice(ctx context.Context, ev fdo.Event, device map[string]any) {
	w.handle(ctx, ev, device)
}

// HandleEvent builds and sends the webhook body for selected events. Delivery is
// asynchronous so the protocol is never blocked by the receiver.
func (w *EventWebhook) HandleEvent(ctx context.Context, ev fdo.Event) {
	w.handle(ctx, ev, nil)
}

func (w *EventWebhook) handle(ctx context.Context, ev fdo.Event, device map[string]any) {
	if w == nil || !w.events[ev.Type.String()] {
		return
	}
	body := WebhookEvent{
		Event:           ev.Type.String(),
		Timestamp:       ev.Timestamp,
		ProtocolVersion: uint16(ev.ProtocolVersion),
		Device:          device,
	}
	if ev.Error != nil {
		body.Error = ev.Error.Error()
	}
	if ev.GUID != nil {
		body.GUID = ev.GUID.String()
		body.Serial, body.Model = w.lookupSerial(ctx, *ev.GUID)
		if ev.Type == fdo.EventTypeTO2Completed || ev.Type == fdo.EventTypeTO2Failed {
			w.mu.Lock()
			body.Credentials = w.creds[*ev.GUID]
			delete(w.creds, *ev.GUID)
			w.mu.Unlock()
		}
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		if err := w.post(context.Background(), body); err != nil {
			slog.Error("event webhook delivery failed", "event", body.Event, "guid", body.GUID, "error", err)
		}
	}()
}

// Wait blocks until in-flight deliveries finish (tests, shutdown).
func (w *EventWebhook) Wait() {
	if w != nil {
		w.wg.Wait()
	}
}

func (w *EventWebhook) post(ctx context.Context, body WebhookEvent) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.Token)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	slog.Debug("event webhook delivered", "event", body.Event, "guid", body.GUID)
	return nil
}

func (w *EventWebhook) lookupSerial(ctx context.Context, guid protocol.GUID) (serial, model string) {
	return voucherSerialModel(ctx, w.db, guid)
}

// voucherSerialModel returns the serial and model recorded when the voucher was received.
// What the supplier stated with its push wins over what voucher_source derived later
// (the Dell OVEExtra device type; those rows also use microsecond timestamps).
func voucherSerialModel(ctx context.Context, db *sql.DB, guid protocol.GUID) (serial, model string) {
	if db == nil {
		return "", ""
	}
	var s, m sql.NullString
	err := db.QueryRowContext(ctx,
		`SELECT serial, model FROM voucher_receiver_audit WHERE guid = ? ORDER BY source_ip = 'voucher_source', received_at DESC LIMIT 1`, guid[:]).Scan(&s, &m)
	if err != nil {
		return "", ""
	}
	return s.String, m.String
}

// voucherSalesInfo returns the order number and purchaser's reference the supplier stated with
// its latest push of the voucher (empty if none).
func voucherSalesInfo(ctx context.Context, db *sql.DB, guid protocol.GUID) (order, reference string) {
	if db == nil {
		return "", ""
	}
	var o, r sql.NullString
	err := db.QueryRowContext(ctx,
		`SELECT order_number, reference FROM voucher_receiver_audit WHERE guid = ? AND source_ip != 'voucher_source' ORDER BY received_at DESC LIMIT 1`, guid[:]).Scan(&o, &r)
	if err != nil {
		return "", ""
	}
	return o.String, r.String
}
