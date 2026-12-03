package device

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ImageOptions décrivent un fichier image et les capacités qu'il émule.
type ImageOptions struct {
	SectorSize int
	// Emulate : "" (aucune purge matérielle), "nvme" ou "ata" — le fichier
	// se comporte alors comme un support offrant cette purge (données
	// remplacées par de l'aléa, comme après un effacement cryptographique).
	Emulate string
}

type image struct {
	f    *os.File
	info Info
	rw   bool
}

// OpenImage ouvre un fichier image comme support.
func OpenImage(path string, write bool, o ImageOptions) (Device, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	flag := os.O_RDONLY
	if write {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(abs, flag, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s n'est pas un fichier ordinaire", abs)
	}
	ss := o.SectorSize
	if ss == 0 {
		ss = 512
	}
	if st.Size() == 0 || st.Size()%int64(ss) != 0 {
		f.Close()
		return nil, fmt.Errorf("taille de l'image (%d) non multiple de %d", st.Size(), ss)
	}
	info := Info{ID: abs, Path: abs, Model: "Image " + filepath.Base(abs), Serial: "IMG-" + fmt.Sprint(st.Size()),
		Bus: "file", Media: MediaImage, Size: st.Size(), SectorSize: ss}
	switch o.Emulate {
	case "nvme":
		info.Caps = Caps{NVMeSanitize: true, NVMeCrypto: true, NVMeBlock: true, Reinitialize: true}
	case "ata":
		info.Caps = Caps{ATASecurity: true, ATAEnhanced: true, ATAEraseMin: 1}
	case "":
	default:
		f.Close()
		return nil, fmt.Errorf("émulation inconnue : %s (nvme, ata)", o.Emulate)
	}
	return &image{f: f, info: info, rw: write}, nil
}

func (d *image) Info() Info                              { return d.info }
func (d *image) ReadAt(p []byte, off int64) (int, error) { return d.f.ReadAt(p, off) }
func (d *image) Close() error                            { return d.f.Close() }

func (d *image) WriteAt(p []byte, off int64) (int, error) {
	if !d.rw {
		return 0, errors.New("support ouvert en lecture seule")
	}
	return d.f.WriteAt(p, off)
}

func (d *image) Purge(ctx context.Context, m Purge) error {
	if !d.rw {
		return errors.New("support ouvert en lecture seule")
	}
	c := d.info.Caps
	ok := (m == PurgeNVMeCrypto && c.NVMeCrypto) || (m == PurgeNVMeBlock && c.NVMeBlock) ||
		(m == PurgeATA && c.ATASecurity) || (m == PurgeATAEnhanced && c.ATAEnhanced)
	if !ok {
		return ErrUnsupported
	}
	buf := make([]byte, 1<<20)
	for off := int64(0); off < d.info.Size; off += int64(len(buf)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := int64(len(buf))
		if off+n > d.info.Size {
			n = d.info.Size - off
		}
		if m == PurgeNVMeBlock {
			clear(buf[:n])
		} else {
			rand.Read(buf[:n])
		}
		if _, err := d.f.WriteAt(buf[:n], off); err != nil {
			return err
		}
	}
	return d.f.Sync()
}
