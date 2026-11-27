package sdkref

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// Vector is proto/testvectors/selfcheck.json: one synthetic image, the build id and the
// answers the gateway expects from it. The Rust client maps the same image at LoadedBase,
// applies the relocations and must give the same answers.
type Vector struct {
	Comment    string            `json:"comment"`
	File       string            `json:"file"`
	LoadedBase uint64            `json:"loaded_base"`
	Relocs     []uint32          `json:"relocs"`
	CodeID     string            `json:"code_id"`
	Challenges []VectorChallenge `json:"challenges"`
	RunJob     VectorRunJob      `json:"run_job"`
}

type VectorChallenge struct {
	RVA    uint32 `json:"rva"`
	Len    uint32 `json:"len"`
	Nonce  string `json:"nonce"`
	Answer string `json:"answer"`
}

type VectorRunJob struct {
	Nonce         string `json:"nonce"`
	ID            uint64 `json:"id"`
	Job           string `json:"job"`
	RunsCompleted uint64 `json:"runs_completed"`
	Answer        string `json:"answer"`
}

func vectorBytes(label string, n int) []byte {
	out := make([]byte, 0, n+32)
	for i := uint32(0); len(out) < n; i++ {
		var c [4]byte
		binary.LittleEndian.PutUint32(c[:], i)
		sum := sha256.Sum256(append([]byte("carthago/v1/vector/"+label), c[:]...))
		out = append(out, sum[:]...)
	}
	return out[:n]
}

// BuildVector is deterministic: the same file every time.
func BuildVector() (*Vector, error) {
	code := vectorBytes("code", 0x2000)
	// Addresses the loader rewrites, one of them across a page and one at the edge of a
	// challenged range.
	relocs := []uint32{TestImageCode + 0x18, TestImageCode + 0x2fd, TestImageCode + 0xffc, TestImageCode + 0x1ff8}
	for _, r := range relocs {
		binary.LittleEndian.PutUint64(code[r-TestImageCode:], TestImageBase+uint64(r)+0x40)
	}
	file := TestImage(code, relocs)
	ref, err := Parse(file)
	if err != nil {
		return nil, err
	}
	v := &Vector{
		Comment:    "A synthetic image (data, not a program) and what the gateway expects an untouched SDK to answer. Written by backend/cmd/gen-testvectors.",
		File:       hex.EncodeToString(file),
		LoadedBase: 0x7ff6_5a31_0000,
		Relocs:     relocs,
		CodeID:     hex.EncodeToString(ref.CodeID[:]),
	}
	for i, c := range []struct{ rva, n uint32 }{
		{TestImageCode, 0x300},           // ends inside a rewritten address
		{TestImageCode + 0x2fe, 0x10},    // begins inside one
		{TestImageCode + 0xf00, 0x200},   // across a page
		{TestImageCode + 0x1000, 0x1000}, // to the end of the section
		{TestImageCode + 0x400, 1},
	} {
		nonce := vectorBytes("nonce"+string(rune('0'+i)), 32)
		a, ok := ref.Answer(nonce, c.rva, c.n)
		if !ok {
			panic("sdkref: a vector range has no answer")
		}
		v.Challenges = append(v.Challenges, VectorChallenge{RVA: c.rva, Len: c.n, Nonce: hex.EncodeToString(nonce), Answer: hex.EncodeToString(a)})
	}
	nonce := vectorBytes("run-job", 32)
	v.RunJob = VectorRunJob{Nonce: hex.EncodeToString(nonce), ID: 0x0102030405060708, Job: "modules", RunsCompleted: 41,
		Answer: hex.EncodeToString(RunJobAnswer(nonce, 0x0102030405060708, "modules", 41))}
	return v, nil
}
