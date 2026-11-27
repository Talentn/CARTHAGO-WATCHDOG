package sdkref

import "encoding/binary"

// TestImage builds a small synthetic 64-bit Windows image for tests and for the shared
// vector: headers, one executable section with the given code, an empty export section and
// a relocation section naming the given addresses in the code. It is data, not a program:
// nothing in it can run. relocs are RVAs of 8-byte absolute addresses.
func TestImage(code []byte, relocs []uint32) []byte {
	const (
		textRVA, textRaw   = 0x1000, 0x400
		sectionSize        = 0x200
		nt, opt, optSize   = 0x80, 0x80 + 24, 240
		characteristicsDLL = 0x2022
	)
	textSize := (len(code) + 0xfff) &^ 0xfff
	edataRVA := uint32(textRVA + textSize) // #nosec G115 -- builds a test image from constants of this file
	relocRVA := edataRVA + 0x1000
	edataRaw := textRaw + textSize
	relocRaw := edataRaw + sectionSize
	f := make([]byte, relocRaw+sectionSize)
	le := binary.LittleEndian
	copy(f, "MZ")
	le.PutUint32(f[0x3c:], nt)
	copy(f[nt:], "PE\x00\x00")
	le.PutUint16(f[nt+4:], 0x8664)
	le.PutUint16(f[nt+6:], 3)
	le.PutUint16(f[nt+20:], optSize)
	le.PutUint16(f[nt+22:], characteristicsDLL)
	le.PutUint16(f[opt:], 0x20b)
	le.PutUint64(f[opt+24:], TestImageBase)
	le.PutUint32(f[opt+32:], 0x1000) // section alignment
	le.PutUint32(f[opt+36:], 0x200)  // file alignment
	le.PutUint32(f[opt+56:], relocRVA+0x1000)
	le.PutUint32(f[opt+60:], textRaw)
	le.PutUint32(f[opt+108:], 16)
	le.PutUint32(f[opt+112:], edataRVA)
	le.PutUint32(f[opt+116:], sectionSize)
	// One block of relocations per page that has any, each padded to four bytes.
	var relocData []byte
	for page := uint32(textRVA); page < uint32(textRVA+textSize); page += 0x1000 { // #nosec G115 -- builds a test image from constants of this file
		var entries []uint16
		for _, r := range relocs {
			if r&^0xfff == page {
				entries = append(entries, 10<<12|uint16(r&0xfff))
			}
		}
		if len(entries) == 0 {
			continue
		}
		if len(entries)%2 == 1 {
			entries = append(entries, 0)
		}
		relocData = le.AppendUint32(relocData, page)
		relocData = le.AppendUint32(relocData, uint32(8+2*len(entries))) // #nosec G115 -- builds a test image from constants of this file
		for _, e := range entries {
			relocData = le.AppendUint16(relocData, e)
		}
	}
	if len(relocData) > sectionSize {
		panic("sdkref: too many relocations for the test image")
	}
	le.PutUint32(f[opt+112+5*8:], relocRVA)
	le.PutUint32(f[opt+116+5*8:], uint32(len(relocData))) // #nosec G115 -- builds a test image from constants of this file
	for i, s := range []struct {
		name            string
		va, raw, size   uint32
		characteristics uint32
	}{
		{".text", textRVA, textRaw, uint32(textSize), 0x60000020},       // #nosec G115 -- builds a test image from constants of this file
		{".edata", edataRVA, uint32(edataRaw), sectionSize, 0x40000040}, // #nosec G115 -- builds a test image from constants of this file
		{".reloc", relocRVA, uint32(relocRaw), sectionSize, 0x42000040}, // #nosec G115 -- builds a test image from constants of this file
	} {
		at := opt + optSize + i*40
		copy(f[at:], s.name)
		le.PutUint32(f[at+8:], s.size)
		le.PutUint32(f[at+12:], s.va)
		le.PutUint32(f[at+16:], s.size)
		le.PutUint32(f[at+20:], s.raw)
		le.PutUint32(f[at+36:], s.characteristics)
	}
	copy(f[textRaw:], code)
	copy(f[relocRaw:], relocData)
	return f
}

const (
	// TestImageBase is the address TestImage is built for.
	TestImageBase = 0x180000000
	// TestImageCode is the RVA of its code.
	TestImageCode = 0x1000
)
