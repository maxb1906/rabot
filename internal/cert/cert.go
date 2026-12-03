// Package cert produit et vérifie le certificat d'effacement (champs de
// l'annexe G de NIST SP 800-88), signé Ed25519.
package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/maxb1906/rabot/internal/device"
	"github.com/maxb1906/rabot/internal/wipe"
)

// Certificate est le certificat d'effacement.
type Certificate struct {
	Schema        string      `json:"schema"` // rabot-certificat/1
	ID            string      `json:"id"`
	Issued        time.Time   `json:"issued"`
	Tool          string      `json:"tool"`
	Version       string      `json:"version"`
	Host          string      `json:"host"`
	Operator      string      `json:"operator"`
	Validator     string      `json:"validator,omitempty"`
	Ticket        string      `json:"ticket,omitempty"`
	Customer      string      `json:"customer,omitempty"`
	Media         device.Info `json:"media"`
	Standard      string      `json:"standard"` // NIST SP 800-88
	Level         string      `json:"level"`    // clear | purge
	Method        wipe.Method `json:"method"`
	Pattern       string      `json:"pattern,omitempty"`
	Verification  string      `json:"verification"`
	Samples       int         `json:"samples"`
	Verified      int         `json:"verified"`
	Failed        int         `json:"failed"`
	Indeterminate int         `json:"indeterminate"`
	Started       time.Time   `json:"started"`
	Ended         time.Time   `json:"ended"`
	Result        string      `json:"result"` // conforme | non-conforme
	Error         string      `json:"error,omitempty"`
	// SamplesSHA256 : empreinte de la liste des échantillons (joints en artefact).
	SamplesSHA256 string `json:"samples_sha256"`
	PublicKey     string `json:"public_key,omitempty"` // Ed25519, base64
	Signature     string `json:"signature,omitempty"`  // sur le JSON sans signature
}

// New construit le certificat à partir du résultat d'effacement.
func New(info device.Info, r *wipe.Result, tool, version, host, operator, validator, ticket, customer string) *Certificate {
	c := &Certificate{Schema: "rabot-certificat/1", Issued: time.Now().UTC(), Tool: tool, Version: version, Host: host,
		Operator: operator, Validator: validator, Ticket: ticket, Customer: customer, Media: info,
		Standard: "NIST SP 800-88", Level: r.Level, Method: r.Method, Pattern: r.Pattern,
		Samples: len(r.Samples), Verified: r.Verified, Failed: r.Failed, Indeterminate: r.Indeterminate,
		Started: r.Started, Ended: r.Ended, Error: r.Error}
	c.Verification = fmt.Sprintf("échantillonnage de %d secteurs (premier, dernier, quartiles, tirage aléatoire), comparaison avant/après", len(r.Samples))
	if r.Method == wipe.Clear {
		c.Verification = fmt.Sprintf("échantillonnage de %d secteurs, contrôle du motif « %s »", len(r.Samples), r.Pattern)
	}
	c.Result = "non-conforme"
	if r.Passed {
		c.Result = "conforme"
	}
	b, _ := json.Marshal(r.Samples)
	h := sha256.Sum256(b)
	c.SamplesSHA256 = hex.EncodeToString(h[:])
	id := sha256.Sum256([]byte(info.Serial + c.Issued.String() + host))
	c.ID = "RBT-" + c.Issued.Format("20060102") + "-" + hex.EncodeToString(id[:4])
	return c
}

func (c *Certificate) payload() ([]byte, error) {
	cp := *c
	cp.Signature = ""
	return json.Marshal(cp)
}

// Sign signe le certificat avec la clé privée.
func (c *Certificate) Sign(key ed25519.PrivateKey) error {
	c.PublicKey = base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	p, err := c.payload()
	if err != nil {
		return err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, p))
	return nil
}

// Verify contrôle la signature ; trusted (facultatif) : clé publique attendue.
func (c *Certificate) Verify(trusted ed25519.PublicKey) error {
	if c.Signature == "" {
		return errors.New("certificat non signé")
	}
	pub, err := base64.StdEncoding.DecodeString(c.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("clé publique du certificat invalide")
	}
	if trusted != nil && !ed25519.PublicKey(pub).Equal(trusted) {
		return errors.New("certificat signé par une autre clé que la clé de confiance")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil {
		return err
	}
	p, err := c.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, p, sig) {
		return errors.New("signature invalide : certificat modifié")
	}
	return nil
}

// Fingerprint renvoie l'empreinte courte d'une clé publique.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

const keyFile, pubFile = "rabot.key", "rabot.pub"

// LoadKey lit la clé de signature dans dir ; absent : nil, nil.
func LoadKey(dir string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(filepath.Join(dir, keyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(string(trim(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("clé de signature illisible : " + filepath.Join(dir, keyFile))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadPublic lit une clé publique (fichier rabot.pub, base64).
func LoadPublic(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := base64.StdEncoding.DecodeString(string(trim(b)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("clé publique illisible : " + path)
	}
	return pub, nil
}

// Keygen crée une paire de clés dans dir (refuse d'écraser).
func Keygen(dir string) (ed25519.PublicKey, error) {
	if _, err := os.Stat(filepath.Join(dir, keyFile)); err == nil {
		return nil, errors.New("une clé existe déjà : " + filepath.Join(dir, keyFile))
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return nil, err
	}
	return pub, os.WriteFile(filepath.Join(dir, pubFile), []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
