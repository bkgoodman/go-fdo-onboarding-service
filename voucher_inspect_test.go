// SPDX-FileCopyrightText: (C) 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/fido-device-onboard/go-fdo"
)

// testdata/acme-rk0021.fdoov: an Acme demo voucher (quick-di -tpm-record-pcrs, Dell OEM payload,
// signed over factory -> Acme -> orchestrator).
func TestInspectVoucher(t *testing.T) {
	b, err := os.ReadFile("testdata/acme-rk0021.fdoov")
	if err != nil {
		t.Fatal(err)
	}
	ov, err := fdo.ParseVoucherPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	ownerSPKI := describeInspectKey(mustOwner(t, ov)).SPKISHA256
	pub, _ := ov.Entries[1].Payload.Val.PublicKey.Public()
	acmeSPKI := describeInspectKey(pub).SPKISHA256
	out, err := inspectVoucher(ov, keyNamer{acmeSPKI: "Acme Machines (trusted)"}, map[string]bool{ownerSPKI: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.GUID == "" || !out.EntriesValid || len(out.Entries) != 3 || !out.OwnedByUs || len(out.DeviceCerts) == 0 || out.PEM == "" {
		t.Fatalf("inspection %+v", out)
	}
	if out.Entries[1].OwnerKey.Name != "Acme Machines (trusted)" || out.Entries[2].SignedBy.Name != "Acme Machines (trusted)" ||
		out.OwnerKey.Name != "this orchestrator (owner key)" {
		t.Fatalf("key names: %+v / %+v / %+v", out.Entries[1].OwnerKey, out.Entries[2].SignedBy, out.OwnerKey)
	}
	got := map[string]inspectExtra{}
	for _, x := range out.Entries[0].Extra {
		got[x.Name] = x
	}
	if !strings.Contains(got["PT_TPM_EK_CERT"].Value, "swtpm-localca") ||
		!strings.Contains(got["PT_TPM_QUOTE"].Value, "PCRs [0 1 2 3 4 5 6 7]") ||
		!strings.Contains(got["Dell OEM (DellMfgInfo)"].Value, "ACME-RK0021") {
		t.Fatalf("extra %+v", out.Entries[0].Extra)
	}
	if _, err := json.Marshal(out); err != nil {
		t.Fatalf("not JSON-encodable: %v", err)
	}
	info := voucherTPMInfo(ov)
	if info["secure_onboarding_possible"] != true || info["scv"] != false {
		t.Fatalf("tpm info %v", info)
	}
}

func mustOwner(t *testing.T, ov *fdo.Voucher) any {
	t.Helper()
	k, err := ov.OwnerPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
