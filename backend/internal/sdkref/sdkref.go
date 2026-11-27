// Package sdkref is the gateway's side of the scan challenges about the SDK's own code:
// from the SDK file a studio registered it works out which build the file is and what an
// untouched SDK answers when it is asked for a keyed digest of a range of its code.
//
// The client side is client/crates/carthago-scan/src/selfcheck.rs. Both work on the
// executable sections as the file holds them: relocations taken out, the import address
// table blanked. The shared vector proto/testvectors/selfcheck.json holds them to the same
// bytes.
//
// What this gives is a check that costs a cheat something, and no more. A cheat with the
// privilege of the game can keep an untouched copy of the SDK's code and answer from it; a
// cheat in the kernel can show a reader one memory and run another. A wrong or missing
// answer is a signal about coverage and is never, by itself, a reason to ban.
package sdkref

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxRange is the longest range one challenge asks for.
	MaxRange = 64 << 10
	// MinNonce is the shortest nonce an answer is made under.
	MinNonce = 16
	// maxCode bounds the code kept per build: an SDK is a few megabytes.
	maxCode = 64 << 20
	// maxFile bounds the file read to register a build.
	MaxFile = 256 << 20

	answerDomain = "carthago/v1/self-code"
	idDomain     = "carthago/v1/sdk-code"
	runJobDomain = "carthago/v1/run-job"

	scnMemExecute = 0x20000000
	dirIAT        = 12
)

// Section is one executable section as the loader maps it before relocation, with the
// import address table blanked.
type Section struct {
	RVA  uint32
	Data []byte
}

// Ref is what the gateway keeps of one SDK build.
type Ref struct {
	// CodeID names the build: the client reports the same value for the same file.
	CodeID   [32]byte
	Sections []Section
}

// Parse reads an SDK file (a 64-bit Windows DLL or program).
func Parse(file []byte) (*Ref, error) {
	f, err := pe.NewFile(bytes.NewReader(file))
	if err != nil {
		return nil, fmt.Errorf("not a Windows program file: %w", err)
	}
	oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, errors.New("not a 64-bit Windows program file")
	}
	iat := oh.DataDirectory[dirIAT]
	r := &Ref{}
	total := 0
	h := sha256.New()
	h.Write([]byte(idDomain))
	for _, s := range f.Sections {
		if s.Characteristics&scnMemExecute == 0 {
			continue
		}
		n := s.VirtualSize
		if n == 0 {
			n = s.Size
		}
		if n == 0 || int(n) > maxCode || total+int(n) > maxCode {
			return nil, errors.New("executable sections are empty or too large for an SDK")
		}
		if uint64(s.VirtualAddress)+uint64(n) > 1<<32 {
			return nil, errors.New("an executable section lies outside the image")
		}
		total += int(n)
		data := make([]byte, n)
		raw := min(s.Size, n)
		if raw > 0 {
			if _, err := io.ReadFull(io.NewSectionReader(bytes.NewReader(file), int64(s.Offset), int64(raw)), data[:raw]); err != nil {
				return nil, fmt.Errorf("section %s: %w", s.Name, err)
			}
		}
		for i := range data {
			if at := s.VirtualAddress + uint32(i); iat.Size != 0 && at >= iat.VirtualAddress && at-iat.VirtualAddress < iat.Size {
				data[i] = 0
			}
		}
		var hdr [8]byte
		binary.LittleEndian.PutUint32(hdr[:4], s.VirtualAddress)
		binary.LittleEndian.PutUint32(hdr[4:], n)
		h.Write(hdr[:])
		h.Write(data)
		r.Sections = append(r.Sections, Section{RVA: s.VirtualAddress, Data: data})
	}
	if len(r.Sections) == 0 {
		return nil, errors.New("the file has no executable section")
	}
	copy(r.CodeID[:], h.Sum(nil))
	return r, nil
}

// Answer is what an untouched SDK of this build answers to a self-code challenge. ok is
// false for a range that is not inside one executable section, is empty or too long, or
// for a nonce that is too short: the client refuses those too.
func (r *Ref) Answer(nonce []byte, rva, n uint32) (answer []byte, ok bool) {
	if n == 0 || n > MaxRange || len(nonce) < MinNonce {
		return nil, false
	}
	for _, s := range r.Sections {
		if rva < s.RVA || uint64(rva-s.RVA)+uint64(n) > uint64(len(s.Data)) {
			continue
		}
		m := hmac.New(sha256.New, nonce)
		m.Write([]byte(answerDomain))
		var hdr [8]byte
		binary.LittleEndian.PutUint32(hdr[:4], rva)
		binary.LittleEndian.PutUint32(hdr[4:], n)
		m.Write(hdr[:])
		m.Write(s.Data[rva-s.RVA : rva-s.RVA+n])
		return m.Sum(nil), true
	}
	return nil, false
}

// Pick chooses a range to ask about. pick(n) returns a number in [0, n); the gateway
// passes a cryptographic source so that the range cannot be guessed in advance.
func (r *Ref) Pick(pick func(n uint32) uint32) (rva, n uint32) {
	total := uint32(0)
	for _, s := range r.Sections {
		total += uint32(len(s.Data)) // #nosec G115 -- the sections of one registered build, bounded together by maxCode (64 MiB) when it was parsed
	}
	at := pick(total)
	for _, s := range r.Sections {
		size := uint32(len(s.Data)) // #nosec G115 -- the sections of one registered build, bounded together by maxCode (64 MiB) when it was parsed
		if at >= size {
			at -= size
			continue
		}
		// Short ranges as well as long ones: a long one always covers a change in a small
		// section, a short one is cheap to ask often.
		longest := min(size, MaxRange)
		shortest := min(longest, 256)
		n = shortest + pick(longest-shortest+1)
		return s.RVA + pick(size-n+1), n
	}
	return 0, 0
}

// RunJobAnswer is the digest of a run-job answer: it ties the answer to one challenge.
func RunJobAnswer(nonce []byte, id uint64, job string, runsCompleted uint64) []byte {
	m := hmac.New(sha256.New, nonce)
	m.Write([]byte(runJobDomain))
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], id)
	m.Write(b[:])
	binary.LittleEndian.PutUint32(b[:4], uint32(len(job))) // #nosec G115 -- the name of a scanner job, a few bytes
	m.Write(b[:4])
	m.Write([]byte(job))
	binary.LittleEndian.PutUint64(b[:], runsCompleted)
	m.Write(b[:])
	return m.Sum(nil)
}

// Encode is the stored form of a build: its sections, one after the other.
func (r *Ref) Encode() []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint32(out, uint32(len(r.Sections))) // #nosec G115 -- the sections of one registered build, bounded together by maxCode (64 MiB) when it was parsed
	for _, s := range r.Sections {
		out = binary.LittleEndian.AppendUint32(out, s.RVA)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(s.Data))) // #nosec G115 -- the sections of one registered build, bounded together by maxCode (64 MiB) when it was parsed
		out = append(out, s.Data...)
	}
	return out
}

// Decode reads what Encode wrote.
func Decode(codeID []byte, b []byte) (*Ref, error) {
	bad := errors.New("stored SDK build is damaged")
	if len(codeID) != 32 || len(b) < 4 {
		return nil, bad
	}
	r := &Ref{}
	copy(r.CodeID[:], codeID)
	count := binary.LittleEndian.Uint32(b)
	b = b[4:]
	for i := uint32(0); i < count; i++ {
		if len(b) < 8 {
			return nil, bad
		}
		rva, n := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])
		b = b[8:]
		if uint64(n) > uint64(len(b)) {
			return nil, bad
		}
		r.Sections = append(r.Sections, Section{RVA: rva, Data: b[:n:n]})
		b = b[n:]
	}
	if len(b) != 0 || len(r.Sections) == 0 {
		return nil, bad
	}
	return r, nil
}
