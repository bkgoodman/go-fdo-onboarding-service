// SPDX-FileCopyrightText: (C) 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/tpm/tpmquote"
)

// Voucher inspection for the admin API (GET /api/v1/admin/vouchers/{guid}/inspect): a decoded,
// display-ready view of a device's ownership voucher. It shows the header, the device
// certificate chain, the chain of owners with a name for every key this service knows, and
// each entry's OVEExtraInfo, decoded per the Device Manufacturing Info app note and the Dell OEM
// payload.

type inspectKey struct {
	Type       string `json:"type"`
	SPKISHA256 string `json:"spki_sha256"`
	PEM        string `json:"pem,omitempty"`
	// Name of the key if this service knows it: "this orchestrator (owner key)" or a trusted
	// supplier / manufacturer from the Voucher Exchange list.
	Name string `json:"name,omitempty"`
}

type inspectCert struct {
	Subject    string `json:"subject"`
	Issuer     string `json:"issuer"`
	NotBefore  string `json:"not_before"`
	NotAfter   string `json:"not_after"`
	KeyType    string `json:"key_type"`
	SPKISHA256 string `json:"spki_sha256"`
}

type inspectExtra struct {
	Key  int    `json:"key"`
	Name string `json:"name"`
	Size int    `json:"size"`
	// Value is a short display value; Detail is structured (decoded CBOR, certificate, baseline).
	Value  string `json:"value,omitempty"`
	Detail any    `json:"detail,omitempty"`
}

type inspectEntry struct {
	Index    int            `json:"index"`
	SignedBy inspectKey     `json:"signed_by"` // the key that owned the voucher before this entry
	OwnerKey inspectKey     `json:"owner_key"` // the key this entry signs the voucher over to
	Extra    []inspectExtra `json:"extra,omitempty"`
}

type voucherInspection struct {
	GUID            string         `json:"guid"`
	DeviceInfo      string         `json:"device_info"`
	Version         uint16         `json:"protocol_version"`
	RendezvousInfo  []string       `json:"rendezvous"`
	ManufacturerKey inspectKey     `json:"manufacturer_key"`
	CertChainHash   string         `json:"cert_chain_hash,omitempty"`
	DeviceCerts     []inspectCert  `json:"device_certificates"`
	Entries         []inspectEntry `json:"entries"`
	EntriesValid    bool           `json:"entries_valid"`
	EntriesError    string         `json:"entries_error,omitempty"`
	OwnerKey        inspectKey     `json:"owner_key"`
	OwnedByUs       bool           `json:"owned_by_this_orchestrator"`
	PEM             string         `json:"pem"`
}

// Device Manufacturing Info app note (draft) OVEExtraInfo payload types.
var ptNames = map[int]string{
	0: "PT_DEVICE_SERIAL", 1: "PT_MANUFACTURER", 2: "PT_MODEL", 3: "PT_DESCRIPTION", 4: "PT_HW_REVISION",
	5: "PT_FW_VERSION", 6: "PT_MAC_ADDR", 7: "PT_SKU", 8: "PT_BATCH_ID", 9: "PT_MFG_ORDER_ID",
	10: "PT_MFG_TIMESTAMP", 11: "PT_MFG_LOCATION", 12: "PT_PRODUCT_URL", 13: "PT_ASSET_TAG",
	14: "PT_TPM_EK_CERT", 15: "PT_TPM_AK_CERT", 16: "PT_TPM_QUOTE", 17: "PT_SCV_DICE_CHAIN",
	18: "PT_SCV_DICE_CONCISE", 19: "PT_SBOM_SPDX_JSON", 20: "PT_SBOM_CYCLONEDX_JSON",
	21: "PT_SBOM_CYCLONEDX_XML", 22: "PT_SBOM_COSWID", 23: "PT_HW_MANIFEST_CORIM",
	24: "PT_HW_MANIFEST_COSWID", 25: "PT_HW_MANIFEST_JSON",
	-65537: "Dell OEM (DellMfgInfo)",
}

func describeInspectKey(pub crypto.PublicKey) inspectKey {
	k := inspectKey{Type: fmt.Sprintf("%T", pub)}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		k.Type = "EC " + p.Curve.Params().Name
	case *rsa.PublicKey:
		k.Type = fmt.Sprintf("RSA %d", p.N.BitLen())
	}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		sum := sha256.Sum256(der)
		k.SPKISHA256 = hex.EncodeToString(sum[:])
		k.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	return k
}

// keyNamer names keys this service knows (SPKI SHA-256 -> name).
type keyNamer map[string]string

func (n keyNamer) name(k inspectKey) inspectKey {
	k.Name = n[k.SPKISHA256]
	return k
}

// inspectVoucher decodes ov. names maps SPKI SHA-256 to known key names; ours is the set of
// this service's owner keys (SPKI SHA-256).
func inspectVoucher(ov *fdo.Voucher, names keyNamer, ours map[string]bool) (*voucherInspection, error) {
	h := ov.Header.Val
	mfg, err := h.ManufacturerKey.Public()
	if err != nil {
		return nil, fmt.Errorf("manufacturer key: %w", err)
	}
	out := &voucherInspection{
		GUID: h.GUID.String(), DeviceInfo: h.DeviceInfo, Version: ov.Version,
		ManufacturerKey: names.name(describeInspectKey(mfg)), EntriesValid: true,
	}
	for _, d := range protocol.ParseDeviceRvInfo(h.RvInfo) {
		var parts []string
		for _, u := range d.URLs {
			parts = append(parts, u.String())
		}
		if d.Bypass {
			parts = append(parts, "bypass (straight to the owner)")
		}
		if d.Delay > 0 {
			parts = append(parts, "delay "+d.Delay.String())
		}
		if len(parts) > 0 {
			out.RendezvousInfo = append(out.RendezvousInfo, strings.Join(parts, ", "))
		}
	}
	if h.CertChainHash != nil {
		out.CertChainHash = h.CertChainHash.Algorithm.String() + " " + hex.EncodeToString(h.CertChainHash.Value)
	}
	if ov.CertChain != nil {
		for _, c := range *ov.CertChain {
			k := describeInspectKey(c.PublicKey)
			out.DeviceCerts = append(out.DeviceCerts, inspectCert{Subject: c.Subject.String(), Issuer: c.Issuer.String(),
				NotBefore: c.NotBefore.UTC().Format("2006-01-02"), NotAfter: c.NotAfter.UTC().Format("2006-01-02"),
				KeyType: k.Type, SPKISHA256: k.SPKISHA256})
		}
	}
	prev := out.ManufacturerKey
	for i, e := range ov.Entries {
		pub, err := e.Payload.Val.PublicKey.Public()
		if err != nil {
			return nil, fmt.Errorf("entry %d key: %w", i, err)
		}
		k := names.name(describeInspectKey(pub))
		if ours[k.SPKISHA256] && k.Name == "" {
			k.Name = "this orchestrator (owner key)"
		}
		ent := inspectEntry{Index: i, SignedBy: prev, OwnerKey: k}
		if x := e.Payload.Val.Extra; x != nil {
			ent.Extra = inspectExtras(x.Val)
		}
		out.Entries = append(out.Entries, ent)
		prev = k
	}
	out.OwnerKey = prev
	out.OwnedByUs = ours[prev.SPKISHA256]
	if err := ov.VerifyEntries(); err != nil {
		out.EntriesValid, out.EntriesError = false, err.Error()
	}
	if b, err := fdo.FormatVoucherPEM(ov); err == nil {
		out.PEM = string(b)
	}
	return out, nil
}

// inspectExtras decodes one entry's OVEExtraInfo, in key order.
func inspectExtras(extra map[int][]byte) []inspectExtra {
	keys := make([]int, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var out []inspectExtra
	for _, k := range keys {
		v := extra[k]
		x := inspectExtra{Key: k, Name: ptNames[k], Size: len(v)}
		if x.Name == "" {
			x.Name = fmt.Sprintf("unknown (%d)", k)
		}
		switch {
		case k == 6 && len(v) == 6:
			x.Value = net.HardwareAddr(v).String()
		case k == 10:
			var t uint64
			if cbor.Unmarshal(v, &t) == nil {
				x.Value = fmt.Sprint(t)
			}
		case k >= 0 && k <= 13 || k == 19 || k == 20 || k == 21 || k == 25:
			if utf8.Valid(v) {
				x.Value = truncate(string(v), 4096)
			}
		case k == 14 || k == 15:
			if c, err := x509.ParseCertificate(v); err == nil {
				ck := describeInspectKey(c.PublicKey)
				x.Value = c.Subject.String() + " (issuer " + c.Issuer.String() + ")"
				x.Detail = inspectCert{Subject: c.Subject.String(), Issuer: c.Issuer.String(),
					NotBefore: c.NotBefore.UTC().Format("2006-01-02"), NotAfter: c.NotAfter.UTC().Format("2006-01-02"),
					KeyType: ck.Type, SPKISHA256: ck.SPKISHA256}
			}
		case k == tpmquote.PTTPMQuote:
			if bl, err := tpmquote.ParseBaseline(v); err != nil {
				x.Value = "INVALID: " + err.Error()
			} else {
				values := map[string]string{}
				for p, val := range bl.Values {
					values[fmt.Sprint(p)] = hex.EncodeToString(val)
				}
				x.Value = fmt.Sprintf("PCR baseline (SHA-256): PCRs %v, values match the quoted digest", bl.PCRs)
				if len(bl.EventLog) > 0 {
					x.Value += fmt.Sprintf(", event log %d bytes", len(bl.EventLog))
				}
				x.Detail = map[string]any{"pcrs": bl.PCRs, "values": values, "event_log_bytes": len(bl.EventLog), "ak_public": bl.AKPublic != nil}
			}
		default:
			var d any
			if cbor.Unmarshal(v, &d) == nil {
				x.Detail = jsonable(d)
				if m, ok := x.Detail.(map[string]any); ok {
					if dell, ok := m["DellMfgInfo"].(map[string]any); ok {
						x.Value = fmt.Sprintf("service tag %v, %v (%v)", dell["serviceTag"], dell["deviceType"], dell["deviceFamily"])
					}
				}
			}
		}
		out = append(out, x)
	}
	return out
}

// jsonable turns decoded CBOR into JSON-encodable values (string map keys, byte strings as
// text when printable, else hex).
func jsonable(v any) any {
	switch t := v.(type) {
	case map[any]any:
		m := map[string]any{}
		for k, val := range t {
			m[fmt.Sprint(jsonable(k))] = jsonable(val)
		}
		return m
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = jsonable(val)
		}
		return out
	case []byte:
		if utf8.Valid(t) && !strings.ContainsFunc(string(t), func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' }) {
			return string(t)
		}
		return hex.EncodeToString(t)
	default:
		return t
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// voucherKeyNames collects the names this service knows for keys: trusted suppliers /
// manufacturers (Voucher Exchange) and its own owner keys.
func voucherKeyNames(ctx context.Context, store *TrustedKeyStore, owner func(context.Context, protocol.KeyType, int) (crypto.Signer, []*x509.Certificate, error)) (keyNamer, map[string]bool) {
	names, ours := keyNamer{}, map[string]bool{}
	if store != nil {
		if keys, err := store.List(ctx); err == nil {
			for _, k := range keys {
				if k.SPKISHA256 != "" {
					names[k.SPKISHA256] = k.Name + " (trusted)"
				}
			}
		}
	}
	if owner != nil {
		for _, kt := range []struct {
			t    protocol.KeyType
			bits int
		}{{protocol.Secp256r1KeyType, 0}, {protocol.Secp384r1KeyType, 0}, {protocol.Rsa2048RestrKeyType, 2048}, {protocol.RsaPkcsKeyType, 2048}, {protocol.RsaPkcsKeyType, 3072}} {
			if s, _, err := owner(ctx, kt.t, kt.bits); err == nil && s != nil {
				k := describeInspectKey(s.Public())
				ours[k.SPKISHA256] = true
				names[k.SPKISHA256] = "this orchestrator (owner key)"
			}
		}
	}
	return names, ours
}
