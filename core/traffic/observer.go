// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/melroy89/angie-guardian/internal/safefile"
)

const (
	ModeOff     = "off"
	ModeObserve = "observe"
)

type Config struct {
	Mode          string     `yaml:"mode"`
	CheckpointDir string     `yaml:"checkpoint_dir"`
	Scopes        []Selector `yaml:"scopes"`
}

type Report struct {
	Enabled    bool    `json:"enabled"`
	Replica    string  `json:"replica,omitempty"`
	Checkpoint string  `json:"checkpoint,omitempty"`
	Scopes     []View  `json:"scopes,omitempty"`
	Recent     []Event `json:"recent,omitempty"`
}

type Observer struct {
	cfg        Config
	replica    string
	scopes     map[Selector]*Scope
	mu         sync.Mutex
	status     string
	recent     []Event
	stop, done chan struct{}
}

func Start(cfg Config, previous *Observer) *Observer {
	if cfg.Mode != ModeObserve {
		return nil
	}
	now := time.Now().Unix() / 60
	o := &Observer{cfg: cfg, scopes: make(map[Selector]*Scope), stop: make(chan struct{}), done: make(chan struct{})}
	o.replica, _ = os.Hostname()

	if previous != nil && previous.cfg.CheckpointDir == cfg.CheckpointDir {
		for _, k := range cfg.Scopes {
			if old := previous.scopes[k]; old != nil {
				o.scopes[k] = old
			} else {
				o.scopes[k] = newScope(k, now)
			}
		}
		previous.mu.Lock()
		o.status = previous.status
		for _, e := range previous.recent {
			if o.scopes[e.Selector] != nil {
				o.recent = append(o.recent, e)
			}
		}
		previous.mu.Unlock()
		// Reused scopes carry their own lastTick. Complete a boundary the old
		// worker missed before the replacement starts waiting for the next one.
		o.tickScopes(now)
	} else {
		for _, k := range cfg.Scopes {
			o.scopes[k] = newScope(k, now)
		}
		if err := o.restore(now); err != nil {
			o.status = err.Error()
		} else {
			o.status = "restored"
		}
	}
	go o.run(now)
	return o
}

func (o *Observer) Scope(k Selector) *Scope { return o.scopes[k] }
func (o *Observer) Stop() {
	if o == nil {
		return
	}
	close(o.stop)
	<-o.done
}

func (o *Observer) Report() Report {
	if o == nil {
		return Report{}
	}
	r := Report{Enabled: true, Replica: o.replica}
	for _, k := range o.cfg.Scopes {
		r.Scopes = append(r.Scopes, o.scopes[k].snapshot())
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	r.Recent = append([]Event(nil), o.recent...)
	r.Checkpoint = o.status
	return r
}

func (o *Observer) run(last int64) {
	defer close(o.done)
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-o.stop:
			o.saveStatus()
			return
		case <-timer.C:
			now := time.Now().Unix() / 60
			if now == last {
				continue
			}
			o.tickScopes(now)
			if now/5 != last/5 {
				o.saveStatus()
			}
			last = now
		}
	}
}

func (o *Observer) tickScopes(now int64) {
	for _, k := range o.cfg.Scopes {
		if ev := o.scopes[k].tick(now); ev != nil {
			o.mu.Lock()
			if len(o.recent) == 32 {
				o.recent = append(o.recent[:0], o.recent[1:]...)
			}
			o.recent = append(o.recent, *ev)
			o.mu.Unlock()
		}
	}
}

func (o *Observer) saveStatus() {
	err := o.save()
	o.mu.Lock()
	defer o.mu.Unlock()
	if err != nil {
		o.status = "write failed: " + err.Error()
	} else if o.status != "restored" && !strings.HasPrefix(o.status, "saved") {
		if o.status == "missing checkpoint" || o.status == "invalid checkpoint" || o.status == "stale checkpoint" {
			o.status = "saved (started with " + o.status + ")"
		} else {
			o.status = "saved"
		}
	}
}

// The fixed-size history and length-limited selector table bound both disk use
// and restore allocations. Only minute timestamps and request counts persist.
const magic = "GTO1"
const maxCheckpoint = 24 << 20

var order = binary.LittleEndian

func (o *Observer) save() error {
	keys, err := json.Marshal(o.cfg.Scopes)
	if err != nil {
		return err
	}
	dir := o.cfg.CheckpointDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".traffic-observer-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	// Stream one scope at a time; a checkpoint at the scope cap must not
	// allocate another complete copy of the replica's history.
	err = o.writeCheckpoint(f, keys)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, "traffic-observer.bin"))
}

func (o *Observer) writeCheckpoint(f io.Writer, keys []byte) error {
	hash := sha256.New()
	dst := io.MultiWriter(f, hash)
	var header [16]byte
	copy(header[:], magic)
	order.PutUint64(header[4:12], uint64(time.Now().Unix()/60))
	order.PutUint32(header[12:16], uint32(len(keys)))
	if _, err := dst.Write(header[:]); err != nil {
		return err
	}
	if _, err := dst.Write(keys); err != nil {
		return err
	}
	buf := make([]byte, 16*retention)
	for _, key := range o.cfg.Scopes {
		s := o.scopes[key]
		s.stateMu.Lock()
		for i, v := range s.history {
			order.PutUint64(buf[16*i:], uint64(v.Minute))
			order.PutUint64(buf[16*i+8:], v.Count)
		}
		s.stateMu.Unlock()
		if _, err := dst.Write(buf); err != nil {
			return err
		}
	}
	_, err := f.Write(hash.Sum(nil))
	return err
}

func (o *Observer) restore(now int64) error {
	data, err := safefile.Read(filepath.Join(o.cfg.CheckpointDir, "traffic-observer.bin"), maxCheckpoint)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("missing checkpoint")
	}
	if err != nil {
		return fmt.Errorf("checkpoint read: %w", err)
	}
	invalid := errors.New("invalid checkpoint")
	if len(data) < 16+sha256.Size || string(data[:4]) != magic {
		return invalid
	}
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], data[len(body):]) {
		return invalid
	}
	written := int64(order.Uint64(body[4:12]))
	if written <= now-retention || written > now {
		return errors.New("stale checkpoint")
	}
	keyBytes := order.Uint32(body[12:16])
	if uint64(keyBytes) > uint64(len(body)-16) {
		return invalid
	}
	n := int(keyBytes)
	var keys []Selector
	if json.Unmarshal(body[16:16+n], &keys) != nil || len(keys) > 64 {
		return invalid
	}
	r := bytes.NewReader(body[16+n:])
	size := 16 * retention
	if r.Len() != len(keys)*size {
		return invalid
	}
	for _, k := range keys {
		if scope := o.scopes[k]; scope != nil {
			if err := binary.Read(r, order, &scope.history); err != nil {
				return invalid
			}
		} else {
			r.Seek(int64(size), io.SeekCurrent)
		}
	}
	return nil
}
