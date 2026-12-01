// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package safefile provides bounded reads for operator-managed artifacts.
package safefile

import (
	"bytes"
	"fmt"
	"io"
	"os"
)

// Read returns at most max bytes. It checks both metadata and the actual read
// so a concurrently replaced or growing file cannot bypass the limit.
func Read(path string, max int64) ([]byte, error) {
	raw, _, err := ReadWithInfo(path, max)
	return raw, err
}

// ReadWithInfo returns the metadata for the same open file as the bytes.
func ReadWithInfo(path string, max int64) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if st.Size() > max {
		return nil, nil, fmt.Errorf("%s exceeds the %d-byte size limit", path, max)
	}
	// Leave room for ReadFrom to check EOF without growing a full buffer.
	buf := bytes.NewBuffer(make([]byte, 0, st.Size()+bytes.MinRead))
	_, err = buf.ReadFrom(io.LimitReader(f, max+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(buf.Len()) > max {
		return nil, nil, fmt.Errorf("%s exceeds the %d-byte size limit", path, max)
	}
	return buf.Bytes(), st, nil
}
