package wipe

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxb1906/rabot/internal/device"
)

func image(t *testing.T, size int, fill bool, emulate string) device.Device {
	t.Helper()
	p := filepath.Join(t.TempDir(), "disk.img")
	b := make([]byte, size)
	if fill {
		rand.Read(b)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := device.OpenImage(p, true, device.ImageOptions{Emulate: emulate})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestClearZeroAndRandom(t *testing.T) {
	for _, pat := range []string{"zero", "random"} {
		d := image(t, 3*block+4096, true, "")
		res, err := Execute(context.Background(), d, Options{Method: Clear, Pattern: pat, SampleRatio: 0.05})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Passed || res.Failed != 0 || res.BytesWritten != int64(3*block+4096) {
			t.Fatalf("%s: %+v", pat, res)
		}
		buf := make([]byte, 512)
		d.ReadAt(buf, 0)
		if pat == "zero" && !bytes.Equal(buf, make([]byte, 512)) {
			t.Fatal("premier secteur non nul")
		}
	}
}

// Un support qui ignore les écritures doit échouer à la vérification.
type liar struct{ device.Device }

func (l liar) WriteAt(p []byte, off int64) (int, error) { return len(p), nil }

func TestClearDetectsIgnoredWrites(t *testing.T) {
	d := image(t, 2*block, true, "")
	res, err := Execute(context.Background(), liar{d}, Options{Method: Clear})
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed || res.Failed == 0 {
		t.Fatalf("écritures ignorées non détectées : %+v", res.Failed)
	}
}

func TestPurgeEmulated(t *testing.T) {
	d := image(t, 2*block, true, "nvme")
	m, _, err := Choose(d.Info(), Auto)
	if err != nil || m != PurgeNVMeCrypto {
		t.Fatalf("%s %v", m, err)
	}
	res, err := Execute(context.Background(), d, Options{Method: m})
	if err != nil || !res.Passed || res.Level != "purge" {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestPurgeBlankIndeterminate(t *testing.T) {
	d := image(t, block, false, "nvme")
	res, err := Execute(context.Background(), d, Options{Method: PurgeNVMeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed || res.Indeterminate == 0 || res.Error == "" {
		t.Fatalf("%+v", res)
	}
}

func TestChooseAndRefusals(t *testing.T) {
	info := device.Info{Media: device.MediaSSD, Size: 1, Caps: device.Caps{ATASecurity: true, ATAEnhanced: true, ATAFrozen: true}, Volumes: []string{"E:"}}
	m, warn, err := Choose(info, Auto)
	if err != nil || m != Clear || len(warn) != 2 {
		t.Fatalf("%s %v %v", m, warn, err)
	}
	if _, _, err := Choose(info, PurgeATA); err == nil {
		t.Fatal("ATA gelé accepté")
	}
	if r := Refusals(info, "e:", "D:"); len(r) != 1 {
		t.Fatal(r)
	}
	info.System = true
	if r := Refusals(info, "F:", "D:"); len(r) != 1 {
		t.Fatal(r)
	}
}

func TestOffsets(t *testing.T) {
	var seed [32]byte
	o := Offsets(1<<30, 512, Options{}, seed)
	if len(o) != 2097 || o[0] != 0 || o[len(o)-1] != (1<<30)-512 {
		t.Fatalf("%d %d", len(o), o[len(o)-1])
	}
}

func TestInterrupted(t *testing.T) {
	d := image(t, 4*block, true, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := Execute(ctx, d, Options{Method: Clear})
	if err == nil || res.Passed {
		t.Fatal("interruption non signalée")
	}
}
