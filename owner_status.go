// SPDX-FileCopyrightText: (C) 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/fsim"
	"github.com/fido-device-onboard/go-fdo/fsim/chunking"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
)

// Owner-side status ("signs of life"): what this service itself sees of a device's onboarding,
// sent to the device config provider as status reports next to the ones the device sends
// (fdo.payload payload-status), with "source": "owner". The device can only report once its
// installer runs; the owner sees much earlier that the firmware connected, which modules it
// offered, and how far a boot image or install media transfer has got.
//
// Reports (phase, message), ref "owner:<what>" so a receiver can replace a report by a newer one
// with the same ref (progress):
//   - connected   firmware FDO client connected (session offers fdo.bmo)
//   - nothing-to-install  the firmware session ended without a boot image (no OS assigned, or
//     the provider does not offer it again because it is already installed)
//   - delivering  boot image / payload transfer, progress in bytes (only transfers >= 1 MiB;
//     throttled to every 10% or 15 s); sent from the first data chunk, so a payload the
//     device refuses (e.g. a report-only session) produces nothing
//   - delivered   the device's image-result / payload-result (state "failed" if it failed)

const (
	ownerStatusMinSize  = 1 << 20
	ownerStatusInterval = 15 * time.Second
)

// ownerStatus is one TO2 session's reporter. Reports are posted in order by one goroutine so
// a slow provider never stalls the TO2 session; when its queue is full, reports are dropped.
type ownerStatus struct {
	post func(map[string]any) error
	q    chan map[string]any
	once sync.Once

	modules   []string
	delivered bool // a boot image was delivered in this session
}

func newOwnerStatus(cfg DeviceConfigProviderConfig, guid protocol.GUID, modules []string) *ownerStatus {
	if cfg.URL == "" || !cfg.OwnerStatus {
		return nil
	}
	return newOwnerStatusWith(func(m map[string]any) error { return postProviderStatus(cfg, guid, m) }, modules)
}

func newOwnerStatusWith(post func(map[string]any) error, modules []string) *ownerStatus {
	o := &ownerStatus{post: post, q: make(chan map[string]any, 64), modules: modules}
	go func() {
		for m := range o.q {
			if err := o.post(m); err != nil {
				slog.Warn("owner status not delivered", "phase", m["phase"], "error", err)
			}
		}
	}()
	return o
}

func (o *ownerStatus) report(phase, state, message, ref string, done, total uint64) {
	if o == nil {
		return
	}
	m := map[string]any{"phase": phase, "state": state, "message": message, "ref": ref,
		"source": "owner", "received": time.Now().UTC().Format(time.RFC3339Nano)}
	if total > 0 {
		m["progress"] = map[string]any{"done": done, "total": total, "unit": "bytes"}
	}
	select {
	case o.q <- m:
	default:
		slog.Warn("owner status queue full; report dropped", "phase", phase)
	}
}

// sessionStarted is called when the session's module state machine is created.
func (o *ownerStatus) sessionStarted() {
	if o == nil || !slices.Contains(o.modules, "fdo.bmo") {
		return
	}
	o.report("connected", "running", "Device connected: firmware FDO client (offers fdo.bmo)", "owner:session", 0, 0)
}

// sessionModulesDone is called once when all owner modules of the session are done.
func (o *ownerStatus) sessionModulesDone() {
	if o == nil {
		return
	}
	if slices.Contains(o.modules, "fdo.bmo") && !o.delivered {
		o.report("nothing-to-install", "running",
			"Firmware session ended without a boot image (no OS assigned, or already installed): the device boots what it has, or asks again later",
			"owner:session", 0, 0)
	}
}

// close stops the reporter after the queued reports are sent.
func (o *ownerStatus) close() {
	if o != nil {
		o.once.Do(func() { close(o.q) })
	}
}

// wrap returns the module with transfer reporting, for fdo.bmo and fdo.payload.
func (o *ownerStatus) wrap(name string, m serviceinfo.OwnerModule) serviceinfo.OwnerModule {
	if o == nil || m == nil || (name != "fdo.bmo" && name != "fdo.payload") {
		return m
	}
	return &statusModule{OwnerModule: m, name: name, st: o}
}

// statusModule watches an owner module's outgoing transfer messages (<x>-begin, <x>-data-N)
// and the device's <x>-result.
type statusModule struct {
	serviceinfo.OwnerModule
	name string
	st   *ownerStatus

	what        string // "boot image" / payload name
	total, done uint64
	started     bool
	lastPct     uint64
	lastAt      time.Time
}

// Transition is forwarded when the wrapped module implements it (the module state machine
// calls it to activate/deactivate modules).
func (m *statusModule) Transition(active bool) error {
	if t, ok := m.OwnerModule.(interface{ Transition(bool) error }); ok {
		return t.Transition(active)
	}
	return nil
}

func (m *statusModule) ref() string {
	kind := strings.TrimPrefix(m.name, "fdo.")
	return "owner:" + kind + ":" + m.what
}

func (m *statusModule) ProduceInfo(ctx context.Context, producer *serviceinfo.Producer) (bool, bool, error) {
	n := len(producer.ServiceInfo())
	block, done, err := m.OwnerModule.ProduceInfo(ctx, producer)
	for _, kv := range producer.ServiceInfo()[n:] {
		m.sent(strings.TrimPrefix(kv.Key, m.name+":"), kv.Val)
	}
	return block, done, err
}

func (m *statusModule) sent(msg string, val []byte) {
	switch {
	case strings.HasSuffix(msg, "-begin") || strings.HasSuffix(msg, "-begin-signed"):
		m.what, m.total, m.done, m.started, m.lastPct = m.describe(msg, val), 0, 0, false, 0
		if !strings.HasSuffix(msg, "-signed") {
			var b chunking.BeginMessage
			if cbor.Unmarshal(val, &b) == nil {
				m.total = b.TotalSize
				m.what = m.describeBegin(b)
			}
		}
	case strings.Contains(msg, "-data-"):
		m.done += bstrLen(val)
		if m.total < ownerStatusMinSize {
			return
		}
		pct := m.done * 100 / m.total
		if !m.started || pct >= m.lastPct+10 || time.Since(m.lastAt) >= ownerStatusInterval {
			m.started, m.lastPct, m.lastAt = true, pct-pct%10, time.Now()
			m.st.report("delivering", "running", fmt.Sprintf("Sending %s: %s of %s", m.what, size(m.done), size(m.total)),
				m.ref(), m.done, m.total)
		}
	}
}

func (m *statusModule) describe(msg string, _ []byte) string {
	if m.name == "fdo.bmo" {
		return "boot image"
	}
	return strings.TrimSuffix(strings.TrimSuffix(msg, "-signed"), "-begin")
}

func (m *statusModule) describeBegin(b chunking.BeginMessage) string {
	typ, _ := b.FSIMFields[-1].(string)
	if m.name == "fdo.bmo" {
		name, _ := b.FSIMFields[-3].(string) // fdo.bmo: -2 is boot args
		if name != "" {
			return "boot image " + name
		}
		return "boot image"
	}
	name, _ := b.FSIMFields[-2].(string)
	switch {
	case name != "":
		return name
	case typ != "":
		return typ
	}
	return "payload"
}

func (m *statusModule) HandleInfo(ctx context.Context, messageName string, messageBody io.Reader) error {
	if messageName != "image-result" && messageName != "payload-result" {
		return m.OwnerModule.HandleInfo(ctx, messageName, messageBody)
	}
	body, err := io.ReadAll(messageBody)
	if err != nil {
		return err
	}
	if err := m.OwnerModule.HandleInfo(ctx, messageName, bytes.NewReader(body)); err != nil {
		return err
	}
	code, msg := m.result()
	state, text := "running", "Delivered "+m.what
	switch {
	case code == 2:
		state, text = "failed", "Device rejected "+m.what
	case m.name == "fdo.bmo":
		text = "Delivered " + m.what + ": device is booting it"
		m.st.delivered = true
	}
	if msg != "" {
		text += " (" + msg + ")"
	}
	if m.total >= ownerStatusMinSize || state == "failed" || m.name == "fdo.bmo" {
		m.st.report("delivered", state, text, m.ref(), m.done, m.total)
	}
	return nil
}

func (m *statusModule) result() (int, string) {
	switch o := m.OwnerModule.(type) {
	case *fsim.BMOOwner:
		if r := o.GetLastResult(); r != nil {
			return r.StatusCode, r.Message
		}
	case *fsim.PayloadOwner:
		if r := o.GetLastResult(); r != nil {
			return r.StatusCode, r.Message
		}
	}
	return 0, ""
}

func size(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KB", n>>10)
}

// bstrLen is the content length of a CBOR byte string (a chunk's data), without decoding it.
func bstrLen(v []byte) uint64 {
	if len(v) == 0 {
		return 0
	}
	hdr := map[byte]int{24: 2, 25: 3, 26: 5, 27: 9}[v[0]&0x1f]
	if hdr == 0 {
		hdr = 1
	}
	if len(v) < hdr {
		return 0
	}
	return uint64(len(v) - hdr)
}
