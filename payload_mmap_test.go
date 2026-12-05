// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestReadPayloadFile_SmallAndMapped(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small")
	if err := os.WriteFile(small, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readPayloadFile(small); err != nil || string(b) != "hi" {
		t.Fatalf("small: %q %v", b, err)
	}
	big := filepath.Join(dir, "big")
	want := bytes.Repeat([]byte{0xA5}, mmapThreshold+10)
	if err := os.WriteFile(big, want, 0o600); err != nil {
		t.Fatal(err)
	}
	b1, err := readPayloadFile(big)
	if err != nil || !bytes.Equal(b1, want) {
		t.Fatalf("mapped content differs (err %v)", err)
	}
	b2, _ := readPayloadFile(big)
	if &b1[0] != &b2[0] {
		t.Fatal("unchanged file should reuse the mapping")
	}
}
