// SPDX-FileCopyrightText: (C) 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"time"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
	"github.com/fido-device-onboard/go-fdo/tpm/tpmquote"
)

// TPMQuoteConfig turns on fdo.tpm-quote for a device ("Secure onboarding"):
// before any other module, the device proves with a fresh TPM quote that it
// is the TPM the manufacturer recorded in the voucher (PT_TPM_EK_CERT), and
// the selected PCRs are compared with the voucher's baseline (PT_TPM_QUOTE).
//
//	enforce (default): any failure ends TO2 before boot images, payloads or
//	                   credentials are sent; the device retries later
//	audit:             the result is reported, onboarding goes on
type TPMQuoteConfig struct {
	PCRs []uint `yaml:"pcrs" json:"pcrs"`
	Mode string `yaml:"mode" json:"mode"`
}

func (c *TPMQuoteConfig) enforce() bool { return c.Mode != "audit" }

func (c *TPMQuoteConfig) validate() error {
	if c.Mode != "" && c.Mode != "enforce" && c.Mode != "audit" {
		return fmt.Errorf("tpm_quote.mode %q (enforce or audit)", c.Mode)
	}
	if len(c.PCRs) == 0 {
		return errors.New("tpm_quote.pcrs is empty")
	}
	for _, p := range c.PCRs {
		if p > 23 {
			return fmt.Errorf("tpm_quote.pcrs: PCR %d out of range 0-23", p)
		}
	}
	return nil
}

// tpmQuoteFail is a serviceinfo.OwnerModule that fails TO2.
type tpmQuoteFail struct{ err error }

var _ serviceinfo.OwnerModule = tpmQuoteFail{}

func (f tpmQuoteFail) HandleInfo(context.Context, string, io.Reader) error { return nil }
func (f tpmQuoteFail) ProduceInfo(context.Context, *serviceinfo.Producer) (bool, bool, error) {
	return false, false, f.err
}

// attestationReport turns a result into the provider status report
// (phase "attestation", source "owner").
func attestationReport(cfg *TPMQuoteConfig, r tpmquote.Result) map[string]any {
	mode := "enforce"
	if !cfg.enforce() {
		mode = "audit"
	}
	values := map[string]string{}
	for i, p := range r.PCRs {
		if i < len(r.Values) {
			values[fmt.Sprint(p)] = hex.EncodeToString(r.Values[i])
		}
	}
	att := map[string]any{
		"passed": r.Passed, "verified": r.Verified, "anchor": r.Anchor, "mode": mode,
		"pcrs": r.PCRs, "values": values, "compared": r.Compared,
		"mismatched": r.Mismatched, "unrecorded": r.Unrecorded, "error": r.Error,
	}
	if r.AKMatchesBaseline != nil {
		att["ak_matches_baseline"] = *r.AKMatchesBaseline
	}
	state, msg := "complete", fmt.Sprintf("TPM attestation passed: PCRs %v match the manufacturer's baseline", r.PCRs)
	switch {
	case !r.Passed && cfg.enforce():
		state, msg = "failed", "TPM attestation FAILED, onboarding refused: "+r.Error
	case !r.Passed:
		state, msg = "complete", "TPM attestation failed (audit only, onboarding continues): "+r.Error
	case !r.Compared:
		msg = fmt.Sprintf("TPM attestation passed (PCRs %v verified, no baseline compared)", r.PCRs)
	}
	return map[string]any{"phase": "attestation", "state": state, "message": msg, "ref": "owner:attestation",
		"source": "owner", "received": time.Now().UTC().Format(time.RFC3339Nano), "attestation": att}
}

// tpmQuoteOwnerModule builds the fdo.tpm-quote owner module for a device.
// It returns nil when nothing is to run (audit mode and the device cannot
// attest). report receives the result (also for refusals decided here).
func tpmQuoteOwnerModule(ctx context.Context, cfg *TPMQuoteConfig, guid protocol.GUID, modules []string,
	voucher func(context.Context, protocol.GUID) (*fdo.Voucher, error), report func(map[string]any)) serviceinfo.OwnerModule {
	id := hex.EncodeToString(guid[:])
	refuse := func(reason string) serviceinfo.OwnerModule {
		r := tpmquote.Result{PCRs: cfg.PCRs, Error: reason}
		log.Printf("[fdo.tpm-quote] %s: %s", id, reason)
		report(attestationReport(cfg, r))
		if cfg.enforce() {
			return tpmQuoteFail{err: fmt.Errorf("%s: %s", tpmquote.ModuleName, reason)}
		}
		return nil
	}
	if err := cfg.validate(); err != nil {
		return refuse(err.Error())
	}
	if !slices.Contains(modules, tpmquote.ModuleName) {
		// The gate is the firmware session (it asks for fdo.bmo): that is where the device gets
		// its OS and credentials. Later sessions of the same device (installer, in-OS agent) run
		// clients without fdo.tpm-quote today; they are not refused, only reported.
		// TODO: add tpmquote.Device to go-fdo-endpoint (installer UKIs, dap-agent) and drop this.
		if !slices.Contains(modules, "fdo.bmo") {
			log.Printf("[fdo.tpm-quote] %s: session without fdo.tpm-quote or fdo.bmo (installer / OS client): not attested", id)
			// A status line only (no "attestation" result): the firmware session's result stands.
			report(map[string]any{"phase": "attestation", "state": "complete", "ref": "owner:attestation-session", "source": "owner",
				"received": time.Now().UTC().Format(time.RFC3339Nano),
				"message":  "Installer / OS session: not attested (this FDO client cannot attest; the firmware session is the gate)"})
			return nil
		}
		return refuse("the device's firmware FDO client does not support fdo.tpm-quote")
	}
	ov, err := voucher(ctx, guid)
	if err != nil {
		return refuse(fmt.Sprintf("voucher: %v", err))
	}
	ek, baseline, err := tpmquote.VoucherTPMData(ov)
	if err != nil {
		return refuse(fmt.Sprintf("voucher TPM data: %v", err))
	}
	if ek == nil {
		return refuse("the voucher records no TPM EK certificate (PT_TPM_EK_CERT)")
	}
	if baseline == nil && cfg.enforce() {
		return refuse("the voucher records no PCR baseline (PT_TPM_QUOTE)")
	}
	return &tpmquote.Owner{
		PCRs: cfg.PCRs, VoucherEK: ek, Baseline: baseline, Enforce: cfg.enforce(),
		Logf: func(format string, args ...any) { log.Printf("[fdo.tpm-quote] "+id+": "+format, args...) },
		OnResult: func(_ context.Context, r tpmquote.Result) {
			log.Printf("[fdo.tpm-quote] %s: result passed=%v verified=%v mismatched=%v unrecorded=%v %s",
				id, r.Passed, r.Verified, r.Mismatched, r.Unrecorded, r.Error)
			report(attestationReport(cfg, r))
		},
	}
}

// voucherTPMInfo describes the TPM data in a voucher for the admin API (the
// RP shows it and offers "Secure onboarding" when it is there).
func voucherTPMInfo(ov *fdo.Voucher) map[string]any {
	out := map[string]any{"ek_cert": false, "baseline": nil}
	ek, bl, err := tpmquote.VoucherTPMData(ov)
	if err != nil {
		out["error"] = err.Error()
	}
	if ek != nil {
		out["ek_cert"] = true
		if c, err := x509.ParseCertificate(ek); err == nil {
			out["ek_subject"], out["ek_issuer"] = c.Subject.String(), c.Issuer.String()
		}
	}
	if bl != nil {
		values := map[string]string{}
		for p, v := range bl.Values {
			values[fmt.Sprint(p)] = hex.EncodeToString(v)
		}
		out["baseline"] = map[string]any{"pcrs": bl.PCRs, "values": values, "bank": "sha256",
			"event_log_bytes": len(bl.EventLog), "ak_public": bl.AKPublic != nil}
	}
	out["secure_onboarding_possible"] = ek != nil && bl != nil
	// SCV (Secured Component Verification) data, not checked yet: PT_SCV_DICE_CHAIN (17) or
	// PT_SCV_DICE_CONCISE (18) in the first entry.
	scv := false
	if ov != nil && len(ov.Entries) > 0 && ov.Entries[0].Payload.Val.Extra != nil {
		x := ov.Entries[0].Payload.Val.Extra.Val
		_, a := x[17]
		_, b := x[18]
		scv = a || b
	}
	out["scv"] = scv
	return out
}
