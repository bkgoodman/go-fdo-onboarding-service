// SPDX-FileCopyrightText: (C) 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/cose"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
	"github.com/fido-device-onboard/go-fdo/tpm/tpmquote"
)

// voucherWithExtra is a voucher whose first entry carries extra.
func voucherWithExtra(extra map[int][]byte) *fdo.Voucher {
	var e cose.Sign1Tag[fdo.VoucherEntryPayload, []byte]
	e.Payload = cbor.NewByteWrap(fdo.VoucherEntryPayload{Extra: cbor.NewBstr(extra)})
	return &fdo.Voucher{Entries: []cose.Sign1Tag[fdo.VoucherEntryPayload, []byte]{e}}
}

func TestTPMQuoteOwnerModuleDecisions(t *testing.T) {
	ctx := context.Background()
	var guid protocol.GUID
	withModule := []string{"devmod", "fdo.bmo", tpmquote.ModuleName}
	noVoucher := func(context.Context, protocol.GUID) (*fdo.Voucher, error) { return nil, errors.New("not found") }
	ekOnly := func(context.Context, protocol.GUID) (*fdo.Voucher, error) {
		return voucherWithExtra(map[int][]byte{tpmquote.PTTPMEKCert: {0x30}}), nil
	}
	for _, tc := range []struct {
		name     string
		cfg      TPMQuoteConfig
		modules  []string
		voucher  func(context.Context, protocol.GUID) (*fdo.Voucher, error)
		wantFail bool // enforce: a module that fails TO2
		wantNil  bool // audit: nothing to run
		wantMsg  string
	}{
		{"firmware without the module, enforce", TPMQuoteConfig{PCRs: []uint{0}}, []string{"fdo.bmo"}, ekOnly, true, false, "does not support"},
		{"firmware without the module, audit", TPMQuoteConfig{PCRs: []uint{0}, Mode: "audit"}, []string{"fdo.bmo"}, ekOnly, false, true, "does not support"},
		{"installer / OS session, enforce: reported, not refused", TPMQuoteConfig{PCRs: []uint{0}}, []string{"fdo.payload", "fdo.credentials"}, ekOnly, false, true, "not attested"},
		{"no voucher", TPMQuoteConfig{PCRs: []uint{0}}, withModule, noVoucher, true, false, "voucher"},
		{"no EK in the voucher", TPMQuoteConfig{PCRs: []uint{0}}, withModule,
			func(context.Context, protocol.GUID) (*fdo.Voucher, error) {
				return voucherWithExtra(map[int][]byte{}), nil
			}, true, false, "no TPM EK"},
		{"no baseline, enforce", TPMQuoteConfig{PCRs: []uint{0}}, withModule, ekOnly, true, false, "no PCR baseline"},
		{"bad baseline", TPMQuoteConfig{PCRs: []uint{0}}, withModule,
			func(context.Context, protocol.GUID) (*fdo.Voucher, error) {
				return voucherWithExtra(map[int][]byte{tpmquote.PTTPMEKCert: {0x30}, tpmquote.PTTPMQuote: {0xff}}), nil
			}, true, false, "voucher TPM data"},
		{"bad mode", TPMQuoteConfig{PCRs: []uint{0}, Mode: "maybe"}, withModule, ekOnly, true, false, "mode"},
		{"PCR out of range", TPMQuoteConfig{PCRs: []uint{24}}, withModule, ekOnly, true, false, "out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reports []map[string]any
			m := tpmQuoteOwnerModule(ctx, &tc.cfg, guid, tc.modules, tc.voucher, func(r map[string]any) { reports = append(reports, r) })
			if len(reports) != 1 || !strings.Contains(reports[0]["message"].(string), tc.wantMsg) {
				t.Fatalf("reports %v, want one containing %q", reports, tc.wantMsg)
			}
			switch {
			case tc.wantNil:
				if m != nil || reports[0]["state"] != "complete" {
					t.Fatalf("audit: module %v, report %v", m, reports[0])
				}
				if _, has := reports[0]["attestation"]; has && strings.Contains(tc.name, "installer") {
					t.Fatalf("an installer session must not replace the firmware session's result: %v", reports[0])
				}
			case tc.wantFail:
				_, _, err := m.ProduceInfo(ctx, serviceinfo.NewProducer(tpmquote.ModuleName, 1300))
				if err == nil || reports[0]["state"] != "failed" {
					t.Fatalf("enforce: err %v, report %v", err, reports[0])
				}
			}
		})
	}
	t.Run("audit, EK only: verify without baseline", func(t *testing.T) {
		m := tpmQuoteOwnerModule(ctx, &TPMQuoteConfig{PCRs: []uint{0, 7}, Mode: "audit"}, guid, withModule, ekOnly, func(map[string]any) {})
		o, ok := m.(*tpmquote.Owner)
		if !ok || o.Enforce || o.Baseline != nil {
			t.Fatalf("module %#v", m)
		}
	})
}

func TestAttestationReport(t *testing.T) {
	cfg := &TPMQuoteConfig{PCRs: []uint{0, 7}}
	r := attestationReport(cfg, tpmquote.Result{Verified: true, Compared: true, Passed: true, PCRs: []uint{0, 7}, Values: [][]byte{{1}, {2}}})
	att := r["attestation"].(map[string]any)
	if r["state"] != "complete" || r["phase"] != "attestation" || r["source"] != "owner" || att["values"].(map[string]string)["7"] != "02" || att["mode"] != "enforce" {
		t.Fatalf("report %v", r)
	}
	r = attestationReport(cfg, tpmquote.Result{Verified: true, Compared: true, Mismatched: []uint{7}, Error: "PCRs differ"})
	if r["state"] != "failed" || !strings.Contains(r["message"].(string), "refused") {
		t.Fatalf("enforce failure %v", r)
	}
	r = attestationReport(&TPMQuoteConfig{PCRs: []uint{0}, Mode: "audit"}, tpmquote.Result{Error: "x"})
	if r["state"] != "complete" || !strings.Contains(r["message"].(string), "audit only") {
		t.Fatalf("audit failure %v", r)
	}
}

func TestRemoteDeviceConfigTPMQuote(t *testing.T) {
	var rc RemoteDeviceConfig
	if err := json.Unmarshal([]byte(`{"tpm_quote": {"pcrs": [0, 2, 7], "mode": "audit"}}`), &rc); err != nil {
		t.Fatal(err)
	}
	var cfg FSIMConfig
	if err := applyRemoteDeviceConfig(&cfg, &rc); err != nil {
		t.Fatal(err)
	}
	if cfg.TPMQuote == nil || len(cfg.TPMQuote.PCRs) != 3 || cfg.TPMQuote.enforce() {
		t.Fatalf("tpm_quote %+v", cfg.TPMQuote)
	}
}
