// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

// mmapThreshold: payload/BMO files at least this large are memory-mapped read-only instead
// of read into the heap. go-fdo's PayloadOwner/BMOOwner take []byte; a mapped file is
// backed by the page cache (reclaimable), so a multi-GB installer ISO does not count as
// anonymous memory against the container limit.
const mmapThreshold = 32 << 20

type mappedFile struct {
	size  int64
	mtime time.Time
	data  []byte
}

var (
	mappedMu    sync.Mutex
	mappedFiles = map[string]mappedFile{}
)

// readPayloadFile returns a file's contents, memory-mapping large files once and reusing
// the mapping while the file is unchanged.
func readPayloadFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() < mmapThreshold {
		return os.ReadFile(path)
	}
	mappedMu.Lock()
	defer mappedMu.Unlock()
	if m, ok := mappedFiles[path]; ok && m.size == st.Size() && m.mtime.Equal(st.ModTime()) {
		return m.data, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap %s: %w", path, err)
	}
	// An older mapping of a replaced file stays mapped: sessions may still be sending it.
	mappedFiles[path] = mappedFile{size: st.Size(), mtime: st.ModTime(), data: data}
	return data, nil
}
