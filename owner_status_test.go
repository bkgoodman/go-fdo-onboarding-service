// SPDX-FileCopyrightText: (C) 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fido-device-onboard/go-fdo/fsim"
	"github.com/fido-device-onboard/go-fdo/fsim/chunking"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
)

type capture struct {
	mu  sync.Mutex
	got []map[string]any
}

func (c *capture) post(m map[string]any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, m)
	return nil
}

func (c *capture) wait(t *testing.T, o *ownerStatus) []map[string]any {
	t.Helper()
	o.close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		if len(o.q) == 0 {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.got...)
}

func phases(rs []map[string]any) string {
	var p []string
	for _, r := range rs {
		p = append(p, r["phase"].(string))
	}
	return strings.Join(p, ",")
}

// drive runs a payload owner module like the TO2 server would, answering the device side:
// accept (or refuse) the transfer, then report the result.
func drive(t *testing.T, m serviceinfo.OwnerModule, accept bool, resultCode int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < 20000; i++ {
		p := serviceinfo.NewProducer("fdo.payload", 1300)
		_, done, err := m.ProduceInfo(ctx, p)
		if err != nil {
			t.Fatalf("ProduceInfo: %v", err)
		}
		for _, kv := range p.ServiceInfo() {
			switch strings.TrimPrefix(kv.Key, "fdo.payload:") {
			case "payload-begin":
				ack, _ := (&chunking.AckMessage{Accepted: accept, ReasonCode: 1}).MarshalCBOR()
				if err := m.HandleInfo(ctx, "payload-ack", bytes.NewReader(ack)); err != nil {
					t.Fatalf("ack: %v", err)
				}
			case "payload-end":
				res, _ := (&chunking.ResultMessage{StatusCode: resultCode, Message: "ok"}).MarshalCBOR()
				if err := m.HandleInfo(ctx, "payload-result", bytes.NewReader(res)); err != nil {
					t.Fatalf("result: %v", err)
				}
			}
		}
		if done {
			return
		}
	}
	t.Fatal("module did not finish")
}

func newPayload(size int) *fsim.PayloadOwner {
	p := &fsim.PayloadOwner{}
	p.AddPayloadWithAck("application/x-iso9660-image", "big.iso", bytes.Repeat([]byte{0x5a}, size), nil)
	return p
}

func TestOwnerStatusPayloadProgress(t *testing.T) {
	c := &capture{}
	o := newOwnerStatusWith(c.post, []string{"fdo.payload"})
	o.sessionStarted() // installer session: no "connected" report
	drive(t, o.wrap("fdo.payload", newPayload(3<<20)), true, 0)
	o.sessionModulesDone()
	rs := c.wait(t, o)
	if len(rs) < 3 {
		t.Fatalf("want delivering reports + delivered, got %s", phases(rs))
	}
	first, last := rs[0], rs[len(rs)-1]
	if first["phase"] != "delivering" || last["phase"] != "delivered" || last["state"] != "running" {
		t.Fatalf("unexpected sequence %s (last state %v)", phases(rs), last["state"])
	}
	prog := last["progress"].(map[string]any)
	if prog["done"].(uint64) != 3<<20 || prog["total"].(uint64) != 3<<20 {
		t.Fatalf("final progress %v, want 3 MiB of 3 MiB", prog)
	}
	for _, r := range rs {
		if r["source"] != "owner" || r["ref"] != "owner:payload:big.iso" {
			t.Fatalf("report %v: want source owner, ref owner:payload:big.iso", r)
		}
	}
	if len(rs) > 13 {
		t.Fatalf("progress not throttled: %d reports", len(rs))
	}
	t.Logf("%d reports: %s; last: %s", len(rs), phases(rs), last["message"])
}

func TestOwnerStatusRefusedPayloadIsSilent(t *testing.T) {
	c := &capture{}
	o := newOwnerStatusWith(c.post, []string{"fdo.payload"})
	drive(t, o.wrap("fdo.payload", newPayload(3<<20)), false, 0)
	if rs := c.wait(t, o); len(rs) != 0 {
		t.Fatalf("refused payload (report-only session) must not report, got %s", phases(rs))
	}
}

func TestOwnerStatusPayloadFailed(t *testing.T) {
	c := &capture{}
	o := newOwnerStatusWith(c.post, []string{"fdo.payload"})
	drive(t, o.wrap("fdo.payload", newPayload(2<<20)), true, 2)
	rs := c.wait(t, o)
	last := rs[len(rs)-1]
	if last["phase"] != "delivered" || last["state"] != "failed" || !strings.Contains(last["message"].(string), "rejected") {
		t.Fatalf("want delivered/failed, got %v", last)
	}
}

func TestOwnerStatusSmallPayloadOnlyResult(t *testing.T) {
	c := &capture{}
	o := newOwnerStatusWith(c.post, []string{"fdo.payload"})
	drive(t, o.wrap("fdo.payload", newPayload(4096)), true, 0)
	if rs := c.wait(t, o); len(rs) != 0 {
		t.Fatalf("small payloads (config files) are not reported, got %s", phases(rs))
	}
}

func TestOwnerStatusFirmwareSession(t *testing.T) {
	c := &capture{}
	o := newOwnerStatusWith(c.post, []string{"devmod", "fdo.bmo"})
	o.sessionStarted()
	o.sessionModulesDone() // nothing assigned: no boot image delivered
	rs := c.wait(t, o)
	if phases(rs) != "connected,nothing-to-install" {
		t.Fatalf("want connected,nothing-to-install, got %s", phases(rs))
	}
}

func TestOwnerStatusDisabled(t *testing.T) {
	var o *ownerStatus // provider not configured / owner_status off
	m := newPayload(10)
	if o.wrap("fdo.payload", m) != serviceinfo.OwnerModule(m) {
		t.Fatal("disabled reporter must not wrap modules")
	}
	o.sessionStarted()
	o.sessionModulesDone()
	o.close()
	if newOwnerStatus(DeviceConfigProviderConfig{URL: "http://x"}, [16]byte{}, nil) != nil {
		t.Fatal("owner_status false must disable the reporter")
	}
}

func TestBstrLen(t *testing.T) {
	for _, tc := range []struct {
		hdr  []byte
		body int
	}{{[]byte{0x45}, 5}, {[]byte{0x58, 0x20}, 32}, {[]byte{0x59, 0x03, 0xf6}, 1014}} {
		v := append(append([]byte{}, tc.hdr...), make([]byte, tc.body)...)
		if got := bstrLen(v); got != uint64(tc.body) {
			t.Fatalf("bstrLen(%x...) = %d, want %d", tc.hdr, got, tc.body)
		}
	}
}
