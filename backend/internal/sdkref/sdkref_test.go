package sdkref

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
)

var testNonce = []byte("0123456789abcdef0123456789abcdef")

func testCode() ([]byte, []uint32) {
	code := make([]byte, 0x2000)
	for i := range code {
		code[i] = byte(i*7 + 3)
	}
	relocs := []uint32{TestImageCode + 0x10, TestImageCode + 0x1fc, TestImageCode + 0x800}
	for _, r := range relocs {
		binary.LittleEndian.PutUint64(code[r-TestImageCode:], TestImageBase+0x1234+uint64(r))
	}
	return code, relocs
}

func TestParseAndAnswer(t *testing.T) {
	code, relocs := testCode()
	ref, err := Parse(TestImage(code, relocs))
	if err != nil {
		t.Fatal(err)
	}
	if len(ref.Sections) != 1 || ref.Sections[0].RVA != TestImageCode || !bytes.Equal(ref.Sections[0].Data, code) {
		t.Fatalf("sections: %d, rva %#x, %d bytes", len(ref.Sections), ref.Sections[0].RVA, len(ref.Sections[0].Data))
	}
	want, ok := ref.Answer(testNonce, TestImageCode+0x100, 0x300)
	if !ok || len(want) != 32 {
		t.Fatalf("answer: %x %v", want, ok)
	}
	// The same bytes under another nonce, and another range under the same nonce, are
	// other answers: one that was seen once cannot be given again.
	if a, _ := ref.Answer([]byte("fedcba9876543210fedcba9876543210"), TestImageCode+0x100, 0x300); bytes.Equal(a, want) {
		t.Fatal("the answer does not depend on the nonce")
	}
	if a, _ := ref.Answer(testNonce, TestImageCode+0x101, 0x300); bytes.Equal(a, want) {
		t.Fatal("the answer does not depend on the range")
	}
	// A changed byte inside the range changes the answer; outside it does not.
	patched := bytes.Clone(code)
	patched[0x250] ^= 0xcc
	other, _ := Parse(TestImage(patched, relocs))
	if a, _ := other.Answer(testNonce, TestImageCode+0x100, 0x300); bytes.Equal(a, want) {
		t.Fatal("patched code gives the same answer")
	}
	if other.CodeID == ref.CodeID {
		t.Fatal("patched code is the same build")
	}
	if a, _ := other.Answer(testNonce, TestImageCode+0x400, 0x100); a == nil {
		t.Fatal("no answer")
	} else if b, _ := ref.Answer(testNonce, TestImageCode+0x400, 0x100); !bytes.Equal(a, b) {
		t.Fatal("a change outside the range changed the answer")
	}

	for name, c := range map[string]struct {
		nonce  []byte
		rva, n uint32
	}{
		"empty":            {testNonce, TestImageCode, 0},
		"too long":         {testNonce, TestImageCode, MaxRange + 1},
		"past the section": {testNonce, TestImageCode + 0x1ff8, 16},
		"not code":         {testNonce, TestImageCode + 0x2000, 16},
		"headers":          {testNonce, 0, 16},
		"overflow":         {testNonce, 0xfffffffb, 16},
		"short nonce":      {testNonce[:8], TestImageCode, 16},
	} {
		if a, ok := ref.Answer(c.nonce, c.rva, c.n); ok || a != nil {
			t.Errorf("%s: answered", name)
		}
	}
}

func TestPickStaysInsideCode(t *testing.T) {
	code, relocs := testCode()
	ref, _ := Parse(TestImage(code, relocs))
	seed := uint32(1)
	next := func(n uint32) uint32 {
		seed = seed*1664525 + 1013904223
		return seed % n
	}
	seen := map[uint32]bool{}
	for range 500 {
		rva, n := ref.Pick(next)
		if _, ok := ref.Answer(testNonce, rva, n); !ok {
			t.Fatalf("picked a range that has no answer: %#x+%#x", rva, n)
		}
		seen[rva] = true
	}
	if len(seen) < 50 {
		t.Fatalf("only %d different ranges in 500 picks", len(seen))
	}
	// Edges of the generator.
	for _, edge := range []func(n uint32) uint32{func(uint32) uint32 { return 0 }, func(n uint32) uint32 { return n - 1 }} {
		rva, n := ref.Pick(edge)
		if _, ok := ref.Answer(testNonce, rva, n); !ok {
			t.Fatalf("edge pick has no answer: %#x+%#x", rva, n)
		}
	}
}

func TestEncodeDecode(t *testing.T) {
	code, relocs := testCode()
	ref, _ := Parse(TestImage(code, relocs))
	back, err := Decode(ref.CodeID[:], ref.Encode())
	if err != nil {
		t.Fatal(err)
	}
	a, _ := ref.Answer(testNonce, TestImageCode+8, 0x400)
	b, _ := back.Answer(testNonce, TestImageCode+8, 0x400)
	if !bytes.Equal(a, b) || back.CodeID != ref.CodeID {
		t.Fatal("a stored build answers differently")
	}
	enc := ref.Encode()
	for name, bad := range map[string][]byte{"empty": nil, "cut": enc[:len(enc)-1], "extra": append(bytes.Clone(enc), 0), "no sections": {0, 0, 0, 0}} {
		if _, err := Decode(ref.CodeID[:], bad); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := Decode(ref.CodeID[:8], enc); err == nil {
		t.Error("short id: decoded")
	}
}

func TestParseRefuses(t *testing.T) {
	for name, file := range map[string][]byte{"empty": nil, "text": []byte("this is not a program"), "zeros": make([]byte, 4096)} {
		if _, err := Parse(file); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// An image whose only section is data has no code to ask about.
	img := TestImage(make([]byte, 0x1000), nil)
	const firstSection = 0x80 + 24 + 240
	binary.LittleEndian.PutUint32(img[firstSection+36:], 0x40000040)
	if _, err := Parse(img); err == nil {
		t.Error("an image without code parsed")
	}
}

func TestRunJobAnswer(t *testing.T) {
	a := RunJobAnswer(testNonce, 7, "modules", 3)
	for name, b := range map[string][]byte{
		"id":    RunJobAnswer(testNonce, 8, "modules", 3),
		"job":   RunJobAnswer(testNonce, 7, "memory", 3),
		"runs":  RunJobAnswer(testNonce, 7, "modules", 4),
		"nonce": RunJobAnswer([]byte("fedcba9876543210fedcba9876543210"), 7, "modules", 3),
	} {
		if bytes.Equal(a, b) {
			t.Errorf("the digest does not depend on the %s", name)
		}
	}
}

// The committed vector is what BuildVector gives now: a change to the digests shows up
// here and in the Rust client's test of the same file.
func TestVectorIsCurrent(t *testing.T) {
	v, err := BuildVector()
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../../proto/testvectors/selfcheck.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), want) {
		t.Fatal("proto/testvectors/selfcheck.json is out of date: run go run ./cmd/gen-testvectors")
	}
}
