package cert

import (
	"encoding/json"
	"testing"

	"github.com/maxb1906/rabot/internal/device"
	"github.com/maxb1906/rabot/internal/wipe"
)

func TestSignVerify(t *testing.T) {
	dir := t.TempDir()
	pub, err := Keygen(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Keygen(dir); err == nil {
		t.Fatal("clé écrasée")
	}
	key, err := LoadKey(dir)
	if err != nil || key == nil {
		t.Fatal(err)
	}
	c := New(device.Info{Serial: "S123", Model: "Disque"}, &wipe.Result{Method: wipe.Clear, Level: "clear", Pattern: "zero", Passed: true, Verified: 3,
		Samples: []wipe.Sample{{Offset: 0}}}, "rabot", "1.0.0", "PC", "M. Dupont", "", "T-1", "")
	if c.Result != "conforme" {
		t.Fatal(c.Result)
	}
	if err := c.Sign(key); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	var back Certificate
	json.Unmarshal(b, &back)
	if err := back.Verify(pub); err != nil {
		t.Fatal(err)
	}
	back.Media.Serial = "AUTRE"
	if err := back.Verify(nil); err == nil {
		t.Fatal("modification non détectée")
	}
}
