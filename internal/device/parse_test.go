package device

import (
	"encoding/binary"
	"testing"
)

func TestParseATAIdentify(t *testing.T) {
	b := make([]byte, 512)
	binary.LittleEndian.PutUint16(b[2*128:], 0x1|0x8|0x20)
	binary.LittleEndian.PutUint16(b[2*89:], 30)
	m := []byte("Samsung SSD   ")
	for i := 0; i+1 < len(m); i += 2 {
		m[i], m[i+1] = m[i+1], m[i]
	}
	copy(b[2*27:], m)
	var c Caps
	ParseATAIdentify(b, &c)
	if !c.ATASecurity || !c.ATAFrozen || !c.ATAEnhanced || c.ATALocked || c.ATAEraseMin != 60 {
		t.Fatalf("%+v", c)
	}
	if s := ATAString(b, 27, 34); s != "Samsung SSD" {
		t.Fatalf("modèle %q", s)
	}
}

func TestParseNVMeIdentify(t *testing.T) {
	b := make([]byte, 4096)
	binary.LittleEndian.PutUint32(b[328:], 0x3)
	var c Caps
	ParseNVMeIdentify(b, &c)
	if !c.NVMeSanitize || !c.NVMeCrypto || !c.NVMeBlock || c.NVMeOverwrite {
		t.Fatalf("%+v", c)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"1": "PhysicalDrive1", `\\.\PhysicalDrive2`: "PhysicalDrive2", "physicaldrive3": "PhysicalDrive3"} {
		if got := Normalize(in); got != want {
			t.Errorf("%s → %s", in, got)
		}
	}
	if MediaFor("SATA", true, true) != MediaHDD || MediaFor("SATA", false, true) != MediaSSD || MediaFor("NVMe", false, false) != MediaNVMe {
		t.Fatal("media")
	}
}
