package seal

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// LedgerEntry is one hash-chained, Ed25519-signed runtime audit record.
type LedgerEntry struct {
	Seq        uint64    `json:"seq"`
	Time       time.Time `json:"ts"`
	Event      string    `json:"event"` // load | unload | shadow_hit | shadow_skip | enforce_block | fuel_trap | bypass | bypass_reject | retire | reject
	SealID     string    `json:"seal_id"`
	FindingID  string    `json:"finding_id,omitempty"`
	WasmSHA256 string    `json:"wasm_sha256,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
	KeyID      string    `json:"key_id"`
	SigB64     string    `json:"sig_b64"`
}

// Ledger appends signed, hash-chained records to a JSONL file for offline audit verification.
type Ledger struct {
	mu       sync.Mutex
	path     string
	priv     ed25519.PrivateKey
	keyID    string
	seq      uint64
	prevHash string
}

func OpenLedger(path string, priv ed25519.PrivateKey) (*Ledger, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("ledger requires a valid ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	l := &Ledger{path: path, priv: priv, keyID: KeyID(pub), prevHash: "genesis"}
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var e LedgerEntry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return nil, fmt.Errorf("corrupt existing ledger line: %w", err)
			}
			l.seq = e.Seq
			l.prevHash = e.Hash
		}
	}
	return l, nil
}

func entryBody(e *LedgerEntry) []byte {
	b, _ := json.Marshal(struct {
		Seq        uint64    `json:"seq"`
		Time       time.Time `json:"ts"`
		Event      string    `json:"event"`
		SealID     string    `json:"seal_id"`
		FindingID  string    `json:"finding_id,omitempty"`
		WasmSHA256 string    `json:"wasm_sha256,omitempty"`
		Detail     string    `json:"detail,omitempty"`
		PrevHash   string    `json:"prev_hash"`
	}{e.Seq, e.Time, e.Event, e.SealID, e.FindingID, e.WasmSHA256, e.Detail, e.PrevHash})
	return b
}

func (l *Ledger) Append(event, sealID, findingID, wasmSHA, detail string) (*LedgerEntry, error) {
	if l == nil {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := &LedgerEntry{
		Seq:        l.seq + 1,
		Time:       time.Now().UTC().Truncate(time.Millisecond),
		Event:      event,
		SealID:     sealID,
		FindingID:  findingID,
		WasmSHA256: wasmSHA,
		Detail:     detail,
		PrevHash:   l.prevHash,
		KeyID:      l.keyID,
	}
	body := entryBody(e)
	e.Hash = sha256Hex(body)
	e.SigB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(l.priv, []byte(e.Hash)))

	line, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	_, werr := f.Write(append(line, '\n'))
	cerr := f.Close()
	if werr != nil {
		return nil, werr
	}
	if cerr != nil {
		return nil, cerr
	}
	l.seq = e.Seq
	l.prevHash = e.Hash
	return e, nil
}

// VerifyLedger verifies the entire hash chain and every Ed25519 signature offline.
func VerifyLedger(path string, pub ed25519.PublicKey) (int, error) {
	if len(pub) != ed25519.PublicKeySize {
		return 0, errors.New("invalid public key")
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var seq uint64
	prev := "genesis"
	count := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e LedgerEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return count, fmt.Errorf("line %d: malformed JSON: %w", count+1, err)
		}
		seq++
		if e.Seq != seq {
			return count, fmt.Errorf("line %d: seq mismatch (got %d, want %d)", count+1, e.Seq, seq)
		}
		if e.PrevHash != prev {
			return count, fmt.Errorf("line %d: broken hash chain", count+1)
		}
		wantHash := sha256Hex(entryBody(&e))
		if e.Hash != wantHash {
			return count, fmt.Errorf("line %d: hash mismatch (entry tampered)", count+1)
		}
		sig, err := base64.StdEncoding.DecodeString(e.SigB64)
		if err != nil || !ed25519.Verify(pub, []byte(e.Hash), sig) {
			return count, fmt.Errorf("line %d: signature invalid", count+1)
		}
		prev = e.Hash
		count++
	}
	return count, sc.Err()
}
