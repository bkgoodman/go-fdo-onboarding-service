// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/fsim"
)

// credentialTypeAuthorizedKey is the fdo.credentials authorized_key type (6, Provisioned): a
// public key the device installs for an account. Local until the go-fdo submodule carries
// fsim.CredentialTypeAuthorizedKey.
const credentialTypeAuthorizedKey = 6

// authorizedKeySpec is the base64 JSON payload of an "authorized_key:<id>:<base64>" spec.
type authorizedKeySpec struct {
	PublicKey     string `json:"public_key"`
	Username      string `json:"username"`
	Role          string `json:"role"`
	CreateAccount bool   `json:"create_account,omitempty"`
	Comment       string `json:"comment,omitempty"`
	AdminReauth   bool   `json:"admin_reauth,omitempty"`
}

// parseCredentialSpec turns a credential spec "type:id:data[:endpoint_url]" (config file or
// device config provider) into a Provisioned Credential:
//
//	password:<id>:<password> | password:<id>:<username>:<password>   (type 1)
//	api_key|oauth2_client_secret|bearer_token:<id>:<secret>          (type 2)
//	authorized_key:<id>:<base64 JSON {public_key, username, role, create_account?, comment?, admin_reauth?}>
//	  (type 6; data sent as the CBOR map AuthorizedKeyCredential, role admin|user|guest)
func parseCredentialSpec(spec string) (fsim.ProvisionedCredential, error) {
	parts := strings.SplitN(spec, ":", 4)
	if len(parts) < 3 || parts[1] == "" {
		return fsim.ProvisionedCredential{}, fmt.Errorf("credential spec %q: expected type:id:data[:endpoint_url]", redactSpec(spec))
	}
	credType, credID, credData := parts[0], parts[1], parts[2]
	cred := fsim.ProvisionedCredential{ID: credID}
	if len(parts) == 4 {
		cred.EndpointURL = parts[3]
	}
	switch credType {
	case "password":
		cred.Type = fsim.CredentialTypePassword
		// credData format for password: "username:password"
		if userPass := strings.SplitN(credData, ":", 2); len(userPass) == 2 {
			cred.Metadata = map[string]any{"username": userPass[0]}
			cred.CredentialData = []byte(userPass[1])
		} else {
			cred.CredentialData = []byte(credData)
		}
	case "api_key", "oauth2_client_secret", "bearer_token":
		cred.Type = fsim.CredentialTypeSecret
		cred.CredentialData = []byte(credData)
	case "authorized_key":
		raw, err := base64.StdEncoding.DecodeString(credData)
		if err != nil {
			return cred, fmt.Errorf("credential %q: authorized_key data is not base64", credID)
		}
		var k authorizedKeySpec
		if err := json.Unmarshal(raw, &k); err != nil {
			return cred, fmt.Errorf("credential %q: authorized_key data is not JSON: %w", credID, err)
		}
		if k.Role != "admin" && k.Role != "user" && k.Role != "guest" {
			return cred, fmt.Errorf("credential %q: authorized_key role %q is not admin, user or guest", credID, k.Role)
		}
		if k.Username == "" || len(strings.Fields(k.PublicKey)) < 2 || strings.ContainsAny(k.PublicKey, "\r\n") {
			return cred, fmt.Errorf("credential %q: authorized_key needs a username and one public key", credID)
		}
		// AuthorizedKeyCredential map keys: -1 public_key, -2 username, -3 role, -4 create_account,
		// -5 comment, -6 admin_reauth (fdo.credentials). Devices built before 2026-12-16 parse only the
		// first-draft text keys: deploy together with rebuilt installers/agents.
		m := map[int]any{-1: k.PublicKey, -2: k.Username, -3: k.Role}
		if k.CreateAccount {
			m[-4] = true
		}
		if k.Comment != "" {
			m[-5] = k.Comment
		}
		if k.AdminReauth {
			m[-6] = true
		}
		data, err := cbor.Marshal(m)
		if err != nil {
			return cred, err
		}
		cred.Type, cred.CredentialData = credentialTypeAuthorizedKey, data
	default:
		return cred, fmt.Errorf("credential %q: unknown type %q (password, api_key, oauth2_client_secret, bearer_token, authorized_key)", credID, credType)
	}
	return cred, nil
}

// redactSpec keeps the type and id of a spec for logging, never the data.
func redactSpec(spec string) string {
	parts := strings.SplitN(spec, ":", 3)
	if len(parts) < 3 {
		return parts[0] + ":..."
	}
	return parts[0] + ":" + parts[1] + ":***"
}
