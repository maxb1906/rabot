package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxb1906/socle/v2/suite"
)

func run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := newTool().MainIO(args, &out, &errb)
	return code, out.String() + errb.String()
}

func TestEraseImageEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RABOT_DATA", filepath.Join(dir, "data"))
	img := filepath.Join(dir, "disk.img")
	b := make([]byte, 2<<20)
	rand.Read(b)
	os.WriteFile(img, b, 0o600)

	if code, _ := run(t, "keygen"); code != 0 {
		t.Fatal("keygen")
	}
	// Simulation : rien n'est écrit.
	code, out := run(t, "erase", "--image", img, "--out", filepath.Join(dir, "sim"))
	if code != suite.ExitOK {
		t.Fatalf("simulation %d %s", code, out)
	}
	if got, _ := os.ReadFile(img); !bytes.Equal(got, b) {
		t.Fatal("la simulation a écrit")
	}
	// --apply sans numéro de série : refus (6), rien n'est écrit.
	if code, out = run(t, "erase", "--image", img, "--apply", "--out", filepath.Join(dir, "ref")); code != suite.ExitRefused {
		t.Fatalf("refus attendu : %d %s", code, out)
	}
	if got, _ := os.ReadFile(img); !bytes.Equal(got, b) {
		t.Fatal("le refus a écrit")
	}
	// Effacement émulé NVMe, certificat signé et vérifiable.
	serial := "IMG-2097152"
	code, out = run(t, "erase", "--image", img, "--emulate", "nvme", "--apply", "--confirm-serial", serial, "--operator", "M. Dupont", "--out", filepath.Join(dir, "ok"))
	if code != suite.ExitOK {
		t.Fatalf("effacement %d %s", code, out)
	}
	certPath := filepath.Join(dir, "ok", "artefacts", "certificat.json")
	if code, out = run(t, "verify", certPath, "--trusted", filepath.Join(dir, "data", "cle", "rabot.pub")); code != 0 {
		t.Fatalf("verify %d %s", code, out)
	}
	var res suite.Result
	rb, _ := os.ReadFile(filepath.Join(dir, "ok", "result.json"))
	json.Unmarshal(rb, &res)
	if len(res.Journal) == 0 || res.Journal[len(res.Journal)-1].Phase != "done" {
		t.Fatalf("journal %+v", res.Journal)
	}
	// Image dans le dossier de sortie : refusée.
	inside := filepath.Join(dir, "in")
	os.MkdirAll(inside, 0o755)
	os.WriteFile(filepath.Join(inside, "x.img"), b, 0o600)
	if code, _ = run(t, "erase", "--image", filepath.Join(inside, "x.img"), "--out", inside); code != suite.ExitRefused {
		t.Fatalf("image dans --out acceptée : %d", code)
	}
}
