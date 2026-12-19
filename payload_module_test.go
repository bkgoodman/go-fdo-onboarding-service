package main

import "testing"

func TestPayloadModuleWanted(t *testing.T) {
	if payloadModuleWanted(&FSIMConfig{}, "") {
		t.Fatal("nothing to send and no provider: fdo.payload not needed")
	}
	if !payloadModuleWanted(&FSIMConfig{}, "http://rp/fdo-config") {
		t.Fatal("provider configured: run fdo.payload so report-only sessions can deliver logs and status")
	}
	if !payloadModuleWanted(&FSIMConfig{InlinePayloads: []InlinePayload{{MIME: "text/plain"}}}, "") {
		t.Fatal("inline payloads: run fdo.payload")
	}
	if !payloadModuleWanted(&FSIMConfig{PayloadFiles: []string{"application/x:/f"}}, "") {
		t.Fatal("payload files: run fdo.payload")
	}
}
