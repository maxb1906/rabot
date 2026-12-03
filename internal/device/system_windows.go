//go:build windows

package device

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Codes IOCTL (winioctl.h, ntddscsi.h).
const (
	ioctlStorageQueryProperty     = 0x2D1400
	ioctlStorageReinitializeMedia = 0x2D9640
	ioctlDiskGetDriveGeometryEx   = 0x700A0
	ioctlVolumeGetDiskExtents     = 0x560000
	ioctlATAPassThrough           = 0x4D02C
	fsctlLockVolume               = 0x90018
	fsctlDismountVolume           = 0x90020

	propDevice          = 0  // StorageDeviceProperty
	propSeekPenalty     = 7  // StorageDeviceSeekPenaltyProperty
	propAdapterProtocol = 49 // StorageAdapterProtocolSpecificProperty

	ataFlagsDRDY    = 0x1
	ataFlagsDataIn  = 0x2
	ataFlagsDataOut = 0x4
	ataHeaderSize   = 48 // sizeof(ATA_PASS_THROUGH_EX) en 64 bits
)

type sysEnum struct{}

// System renvoie l'énumérateur des disques physiques Windows.
func System() Enumerator { return sysEnum{} }

func openRaw(path string, write bool) (windows.Handle, error) {
	access := uint32(windows.GENERIC_READ)
	if write {
		access |= windows.GENERIC_WRITE
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
}

func ioctl(h windows.Handle, code uint32, in []byte, out []byte) (int, error) {
	var n uint32
	var ip, op *byte
	if len(in) > 0 {
		ip = &in[0]
	}
	if len(out) > 0 {
		op = &out[0]
	}
	err := windows.DeviceIoControl(h, code, ip, uint32(len(in)), op, uint32(len(out)), &n, nil)
	return int(n), err
}

func cstr(b []byte, off uint32) string {
	if off == 0 || int(off) >= len(b) {
		return ""
	}
	s := b[off:]
	if i := strings.IndexByte(string(s), 0); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(string(s))
}

// diskNumbers renvoie, pour chaque lettre de lecteur, les disques qui la portent.
func volumeDisks() map[string][]int {
	out := map[string][]int{}
	for c := 'A'; c <= 'Z'; c++ {
		h, err := openRaw(`\\.\`+string(c)+":", false)
		if err != nil {
			continue
		}
		buf := make([]byte, 8+24*16)
		if _, err := ioctl(h, ioctlVolumeGetDiskExtents, nil, buf); err == nil {
			n := int(binary.LittleEndian.Uint32(buf))
			for i := 0; i < n && 8+24*i+4 <= len(buf); i++ {
				out[string(c)+":"] = append(out[string(c)+":"], int(binary.LittleEndian.Uint32(buf[8+24*i:])))
			}
		}
		windows.CloseHandle(h)
	}
	return out
}

func systemLetters() []string {
	sd := strings.ToUpper(os.Getenv("SystemDrive"))
	if sd == "" {
		sd = "C:"
	}
	out := []string{sd}
	if wd, err := windows.GetWindowsDirectory(); err == nil && len(wd) >= 2 && !strings.EqualFold(wd[:2], sd) {
		out = append(out, strings.ToUpper(wd[:2]))
	}
	if exe, err := os.Executable(); err == nil && len(exe) >= 2 && exe[1] == ':' {
		out = append(out, strings.ToUpper(exe[:2]))
	}
	return out
}

func (sysEnum) List() ([]Info, error) {
	vols := volumeDisks()
	sys := map[int]bool{}
	for _, l := range systemLetters() {
		for _, d := range vols[l] {
			sys[d] = true
		}
	}
	var list []Info
	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("PhysicalDrive%d", i)
		h, err := openRaw(`\\.\`+id, false)
		if err != nil {
			continue
		}
		info := describe(h, id)
		windows.CloseHandle(h)
		info.System = sys[i]
		for l, ds := range vols {
			for _, d := range ds {
				if d == i {
					info.Volumes = append(info.Volumes, l)
				}
			}
		}
		list = append(list, info)
	}
	if len(list) == 0 {
		return nil, errors.New("aucun disque physique accessible (droits administrateur requis)")
	}
	return list, nil
}

func describe(h windows.Handle, id string) Info {
	info := Info{ID: id, Path: `\\.\` + id, SectorSize: 512}
	q := make([]byte, 12)
	binary.LittleEndian.PutUint32(q, propDevice)
	out := make([]byte, 1024)
	if _, err := ioctl(h, ioctlStorageQueryProperty, q, out); err == nil {
		info.Removable = out[10] != 0
		vendor := cstr(out, binary.LittleEndian.Uint32(out[12:]))
		product := cstr(out, binary.LittleEndian.Uint32(out[16:]))
		info.Model = strings.TrimSpace(vendor + " " + product)
		info.Firmware = cstr(out, binary.LittleEndian.Uint32(out[20:]))
		info.Serial = cstr(out, binary.LittleEndian.Uint32(out[24:]))
		info.Bus = BusName(binary.LittleEndian.Uint32(out[28:]))
	}
	geo := make([]byte, 256)
	if _, err := ioctl(h, ioctlDiskGetDriveGeometryEx, nil, geo); err == nil {
		if ss := int(binary.LittleEndian.Uint32(geo[20:])); ss > 0 {
			info.SectorSize = ss
		}
		info.Size = int64(binary.LittleEndian.Uint64(geo[24:]))
	}
	binary.LittleEndian.PutUint32(q, propSeekPenalty)
	sp := make([]byte, 12)
	_, err := ioctl(h, ioctlStorageQueryProperty, q, sp)
	info.Media = MediaFor(info.Bus, err == nil && sp[8] != 0, err == nil)
	switch info.Bus {
	case "NVMe":
		if b, err := nvmeIdentify(h); err == nil {
			ParseNVMeIdentify(b, &info.Caps)
			info.Caps.Reinitialize = info.Caps.NVMeSanitize
		} else {
			info.Caps.DetectionError = err.Error()
		}
	case "ATA", "SATA":
		if b, err := ataCommand(h, 0xEC, nil, true, 10); err == nil {
			ParseATAIdentify(b, &info.Caps)
			if info.Serial == "" {
				info.Serial = ATAString(b, 10, 20)
			}
		} else {
			info.Caps.DetectionError = err.Error()
		}
	}
	return info
}

// nvmeIdentify lit Identify Controller (CNS 1) par la requête protocolaire.
func nvmeIdentify(h windows.Handle) ([]byte, error) {
	const specSize, dataLen = 40, 4096
	in := make([]byte, 8+specSize+dataLen)
	binary.LittleEndian.PutUint32(in[0:], propAdapterProtocol)
	s := in[8:]
	binary.LittleEndian.PutUint32(s[0:], 3)         // ProtocolTypeNvme
	binary.LittleEndian.PutUint32(s[4:], 1)         // NVMeDataTypeIdentify
	binary.LittleEndian.PutUint32(s[8:], 1)         // NVME_IDENTIFY_CNS_CONTROLLER
	binary.LittleEndian.PutUint32(s[16:], specSize) // ProtocolDataOffset
	binary.LittleEndian.PutUint32(s[20:], dataLen)  // ProtocolDataLength
	out := make([]byte, len(in))
	if _, err := ioctl(h, ioctlStorageQueryProperty, in, out); err != nil {
		return nil, err
	}
	off := 8 + int(binary.LittleEndian.Uint32(out[8+16:]))
	if off+dataLen > len(out) {
		return nil, errors.New("réponse Identify NVMe tronquée")
	}
	return out[off : off+dataLen], nil
}

// ataCommand envoie une commande ATA (bloc de 512 octets en entrée ou en
// sortie) par IOCTL_ATA_PASS_THROUGH.
func ataCommand(h windows.Handle, cmd byte, data []byte, in bool, timeoutS uint32) ([]byte, error) {
	buf := make([]byte, ataHeaderSize+512)
	binary.LittleEndian.PutUint16(buf[0:], ataHeaderSize)
	flags := uint16(ataFlagsDRDY)
	if in {
		flags |= ataFlagsDataIn
	} else if data != nil {
		flags |= ataFlagsDataOut
		copy(buf[ataHeaderSize:], data)
	}
	binary.LittleEndian.PutUint16(buf[2:], flags)
	if in || data != nil {
		binary.LittleEndian.PutUint32(buf[8:], 512)
	}
	binary.LittleEndian.PutUint32(buf[12:], timeoutS)
	binary.LittleEndian.PutUint64(buf[24:], ataHeaderSize)
	tf := buf[40:48]
	if in || data != nil {
		tf[1] = 1 // SectorCount
	}
	tf[6] = cmd
	if _, err := ioctl(h, ioctlATAPassThrough, buf, buf); err != nil {
		return nil, err
	}
	if status := buf[40+7]; status&0x01 != 0 { // ERR
		return nil, fmt.Errorf("commande ATA 0x%02X refusée par le disque (état 0x%02X)", cmd, status)
	}
	return buf[ataHeaderSize:], nil
}

type sysDevice struct {
	h     windows.Handle
	vols  []windows.Handle
	info  Info
	write bool
}

func (sysEnum) Open(id string, write bool) (Device, error) {
	list, err := sysEnum{}.List()
	if err != nil {
		return nil, err
	}
	info, err := Find(list, id)
	if err != nil {
		return nil, err
	}
	d := &sysDevice{info: info, write: write}
	if write {
		// Volumes du disque : verrouillés et démontés, poignées gardées
		// ouvertes jusqu'à la fin (sinon Windows les remonte).
		for _, v := range info.Volumes {
			vh, err := openRaw(`\\.\`+v, true)
			if err != nil {
				d.Close()
				return nil, fmt.Errorf("volume %s : %w", v, err)
			}
			d.vols = append(d.vols, vh)
			if _, err := ioctl(vh, fsctlLockVolume, nil, nil); err != nil {
				d.Close()
				return nil, fmt.Errorf("verrouillage du volume %s impossible (fichiers ouverts ?) : %w", v, err)
			}
			if _, err := ioctl(vh, fsctlDismountVolume, nil, nil); err != nil {
				d.Close()
				return nil, fmt.Errorf("démontage du volume %s : %w", v, err)
			}
		}
	}
	if d.h, err = openRaw(info.Path, write); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func (d *sysDevice) Info() Info { return d.info }

func (d *sysDevice) ReadAt(p []byte, off int64) (int, error) {
	return rw(d.h, p, off, false)
}

func (d *sysDevice) WriteAt(p []byte, off int64) (int, error) {
	if !d.write {
		return 0, errors.New("support ouvert en lecture seule")
	}
	return rw(d.h, p, off, true)
}

func rw(h windows.Handle, p []byte, off int64, write bool) (int, error) {
	ov := windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(off >> 32)}
	var n uint32
	var err error
	if write {
		err = windows.WriteFile(h, p, &n, &ov)
	} else {
		err = windows.ReadFile(h, p, &n, &ov)
	}
	return int(n), err
}

func (d *sysDevice) Close() error {
	if d.h != 0 {
		windows.CloseHandle(d.h)
		d.h = 0
	}
	for _, v := range d.vols {
		windows.CloseHandle(v)
	}
	d.vols = nil
	return nil
}

func (d *sysDevice) Purge(ctx context.Context, m Purge) error {
	if !d.write {
		return errors.New("support ouvert en lecture seule")
	}
	switch m {
	case PurgeNVMeCrypto, PurgeNVMeBlock:
		return d.reinitialize(m)
	case PurgeATA, PurgeATAEnhanced:
		return d.ataErase(m == PurgeATAEnhanced)
	}
	return ErrUnsupported
}

// reinitialize : IOCTL_STORAGE_REINITIALIZE_MEDIA (Sanitize NVMe, Windows 10
// 1903+). STORAGE_REINITIALIZE_MEDIA : Version, Size, TimeoutInSeconds,
// SanitizeOption (SanitizeMode sur 4 bits : 1 bloc, 2 cryptographique).
func (d *sysDevice) reinitialize(m Purge) error {
	in := make([]byte, 16)
	binary.LittleEndian.PutUint32(in[0:], 16)
	binary.LittleEndian.PutUint32(in[4:], 16)
	binary.LittleEndian.PutUint32(in[8:], 3600)
	mode := uint32(2)
	if m == PurgeNVMeBlock {
		mode = 1
	}
	binary.LittleEndian.PutUint32(in[12:], mode)
	_, err := ioctl(d.h, ioctlStorageReinitializeMedia, in, nil)
	return err
}

// ataErase : SET PASSWORD (utilisateur, mot de passe temporaire), ERASE
// PREPARE, ERASE UNIT. Le disque retire le mot de passe à la fin.
func (d *sysDevice) ataErase(enhanced bool) error {
	c := d.info.Caps
	if c.ATAFrozen {
		return errors.New("sécurité ATA gelée par le BIOS : mettre le poste en veille et le réveiller, ou brancher le disque à chaud, puis recommencer")
	}
	if c.ATALocked {
		return errors.New("disque verrouillé par un mot de passe ATA existant")
	}
	block := make([]byte, 512)
	copy(block[2:], []byte("rabot"))
	if _, err := ataCommand(d.h, 0xF1, block, false, 15); err != nil {
		return fmt.Errorf("SECURITY SET PASSWORD : %w", err)
	}
	if _, err := ataCommand(d.h, 0xF3, nil, false, 15); err != nil {
		return fmt.Errorf("SECURITY ERASE PREPARE : %w", err)
	}
	if enhanced {
		binary.LittleEndian.PutUint16(block[0:], 0x2)
	}
	timeout := uint32(c.ATAEraseMin*60*2 + 600)
	start := time.Now()
	if _, err := ataCommand(d.h, 0xF4, block, false, timeout); err != nil {
		return fmt.Errorf("SECURITY ERASE UNIT (après %s) : %w", time.Since(start).Round(time.Second), err)
	}
	return nil
}
