package device

import (
	"encoding/binary"
	"strings"
)

// ParseATAIdentify lit les capacités de sécurité d'un bloc IDENTIFY DEVICE
// (512 octets, mots little-endian) : mots 128 (état), 89 et 90 (durées).
func ParseATAIdentify(b []byte, c *Caps) {
	if len(b) < 512 {
		return
	}
	w := func(i int) uint16 { return binary.LittleEndian.Uint16(b[2*i:]) }
	sec := w(128)
	c.ATASecurity = sec&0x1 != 0
	c.ATALocked = sec&0x4 != 0
	c.ATAFrozen = sec&0x8 != 0
	c.ATAEnhanced = c.ATASecurity && sec&0x20 != 0
	t := int(w(89) & 0xff)
	if w(89)&0x8000 != 0 { // format étendu : 15 bits
		t = int(w(89) & 0x7fff)
	}
	if t > 0 && t < 255 {
		c.ATAEraseMin = 2 * t
	}
}

// ATAString lit une chaîne ATA (octets permutés par mot) des mots [from, to).
func ATAString(b []byte, from, to int) string {
	if len(b) < 2*to {
		return ""
	}
	out := make([]byte, 0, 2*(to-from))
	for i := from; i < to; i++ {
		out = append(out, b[2*i+1], b[2*i])
	}
	return strings.TrimSpace(string(out))
}

// ParseNVMeIdentify lit SANICAP (octets 328-331) d'un bloc Identify
// Controller (4096 octets).
func ParseNVMeIdentify(b []byte, c *Caps) {
	if len(b) < 332 {
		return
	}
	s := binary.LittleEndian.Uint32(b[328:])
	c.NVMeCrypto = s&0x1 != 0
	c.NVMeBlock = s&0x2 != 0
	c.NVMeOverwrite = s&0x4 != 0
	c.NVMeSanitize = c.NVMeCrypto || c.NVMeBlock || c.NVMeOverwrite
}

// BusName traduit STORAGE_BUS_TYPE.
func BusName(t uint32) string {
	names := map[uint32]string{1: "SCSI", 2: "ATAPI", 3: "ATA", 4: "1394", 6: "FibreChannel", 7: "USB", 8: "RAID", 9: "iSCSI",
		0xA: "SAS", 0xB: "SATA", 0xC: "SD", 0xD: "MMC", 0xE: "Virtual", 0xF: "FileBackedVirtual", 0x10: "Spaces", 0x11: "NVMe"}
	if n, ok := names[t]; ok {
		return n
	}
	return "Unknown"
}

// MediaFor déduit la nature du support du bus et de la pénalité de
// recherche (seek penalty : disque rotatif).
func MediaFor(bus string, seekPenalty, known bool) Media {
	switch bus {
	case "NVMe":
		return MediaNVMe
	case "USB", "SD", "MMC":
		return MediaUSB
	case "ATA", "SATA", "SCSI", "SAS", "RAID":
		if !known {
			return MediaOther
		}
		if seekPenalty {
			return MediaHDD
		}
		return MediaSSD
	}
	return MediaOther
}
