// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

// FSIMConfig represents device-specific FSIM settings
type FSIMConfig struct {
	Downloads       []string `yaml:"downloads"`
	UploadDir       string   `yaml:"upload_dir"`
	Uploads         []string `yaml:"uploads"`
	Wgets           []string `yaml:"wgets"`
	Sysconfig       []string `yaml:"sysconfig"`
	PayloadFile     string   `yaml:"payload_file"`
	PayloadMime     string   `yaml:"payload_mime"`
	PayloadFiles    []string `yaml:"payload_files"`
	BMOFile         string   `yaml:"bmo_file"`
	BMOImageType    string   `yaml:"bmo_image_type"`
	BMOFiles        []string `yaml:"bmo_files"`
	BMOTlsCA        string   `yaml:"bmo_tls_ca"`
	BMOExpectedHash string   `yaml:"bmo_expected_hash"`
	BMOMetaSigner   string   `yaml:"bmo_meta_signer"`
	WiFiConfigFile  string   `yaml:"wifi_config_file"`
	Credentials     []string `yaml:"credentials"`
	PubkeyRequests  []string `yaml:"pubkey_requests"`
	CommandDate     bool     `yaml:"command_date"`
	SingleSidedWiFi bool     `yaml:"single_sided_wifi"`
	// TPMQuote turns on fdo.tpm-quote ("Secure onboarding", tpm_quote.go).
	TPMQuote *TPMQuoteConfig `yaml:"tpm_quote"`

	// InlinePayloads come from the device config provider (not settable in YAML).
	InlinePayloads []InlinePayload `yaml:"-"`
	// Inline BMO trust material from the device config provider (instead of bmo_tls_ca / bmo_meta_signer files).
	BMOTlsCAPEM      []byte `yaml:"-"`
	BMOMetaSignerPEM []byte `yaml:"-"`
}

// DeviceConfig represents a device-specific configuration file
type DeviceConfig struct {
	DeviceGUID string     `yaml:"device_guid"`
	Group      string     `yaml:"group"` // Reference to group config
	Hostname   string     `yaml:"hostname"`
	FSIM       FSIMConfig `yaml:"fsim"`
}

// GroupConfig represents a group configuration file
type GroupConfig struct {
	GroupName   string     `yaml:"group_name"`
	Description string     `yaml:"description"`
	FSIM        FSIMConfig `yaml:"fsim"`
}
