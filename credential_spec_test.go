// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/fsim"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParseCredentialSpec(t *testing.T) {
	c, err := parseCredentialSpec("password:admin:secret")
	if err != nil || c.Type != fsim.CredentialTypePassword || c.ID != "admin" || string(c.CredentialData) != "secret" {
		t.Fatalf("password: %+v %v", c, err)
	}
	c, err = parseCredentialSpec("api_key:dap-agent-config:" + b64("EO_IP=1\n"))
	if err != nil || c.Type != fsim.CredentialTypeSecret || c.ID != "dap-agent-config" {
		t.Fatalf("secret: %+v %v", c, err)
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIECb1b7JjbIThvin1gum8LH5ctWoCCKGuUsyAQoa3ko3 op@laptop"
	c, err = parseCredentialSpec("authorized_key:ssh-key-1:" + b64(`{"public_key":"`+key+`","username":"op","role":"admin","create_account":true}`))
	if err != nil || c.Type != 6 || c.ID != "ssh-key-1" {
		t.Fatalf("authorized_key: %+v %v", c, err)
	}
	var m map[string]any
	if err := cbor.Unmarshal(c.CredentialData, &m); err != nil || m["public_key"] != key || m["username"] != "op" || m["role"] != "admin" || m["create_account"] != true || len(m) != 4 {
		t.Fatalf("authorized_key CBOR: %v %v", m, err)
	}
	for name, spec := range map[string]string{
		"too short":   "password:admin",
		"no id":       "api_key::x",
		"bad type":    "token:x:y",
		"not base64":  "authorized_key:k:!!!",
		"not json":    "authorized_key:k:" + b64("nope"),
		"bad role":    "authorized_key:k:" + b64(`{"public_key":"`+key+`","username":"op","role":"root"}`),
		"no username": "authorized_key:k:" + b64(`{"public_key":"`+key+`","role":"user"}`),
		"two keys":    "authorized_key:k:" + b64(`{"public_key":"`+key+`\n`+key+`","username":"op","role":"user"}`),
	} {
		_, err := parseCredentialSpec(spec)
		if err == nil {
			t.Errorf("%s: want error", name)
		} else if strings.Contains(err.Error(), "secret") && name == "too short" {
			t.Errorf("%s: error leaks data: %v", name, err)
		}
	}
	if got := redactSpec("password:admin:hunter2"); strings.Contains(got, "hunter2") {
		t.Fatalf("redact: %s", got)
	}
}
