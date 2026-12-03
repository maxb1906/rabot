// Package wipe choisit la méthode d'effacement (NIST SP 800-88), l'exécute
// sur un device.Device et vérifie le résultat par échantillonnage.
package wipe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"sort"
	"time"

	"github.com/maxb1906/rabot/internal/device"
)

// Method est une méthode demandée ou retenue.
type Method string

const (
	Auto             Method = "auto"
	Clear            Method = "clear"
	PurgeNVMeCrypto  Method = "purge-nvme-crypto"
	PurgeNVMeBlock   Method = "purge-nvme-block"
	PurgeATA         Method = "purge-ata"
	PurgeATAEnhanced Method = "purge-ata-enhanced"
)

// Methods liste les méthodes acceptées par --method.
var Methods = []Method{Auto, Clear, PurgeNVMeCrypto, PurgeNVMeBlock, PurgeATA, PurgeATAEnhanced}

// Level est le niveau NIST atteint.
func (m Method) Level() string {
	if m == Clear {
		return "clear"
	}
	return "purge"
}

func (m Method) purge() device.Purge {
	switch m {
	case PurgeNVMeCrypto:
		return device.PurgeNVMeCrypto
	case PurgeNVMeBlock:
		return device.PurgeNVMeBlock
	case PurgeATA:
		return device.PurgeATA
	case PurgeATAEnhanced:
		return device.PurgeATAEnhanced
	}
	return ""
}

// Choose retient la méthode : la purge matérielle la plus forte disponible
// pour auto, sinon la méthode demandée si le support la permet.
func Choose(info device.Info, req Method) (Method, []string, error) {
	c := info.Caps
	avail := map[Method]bool{
		Clear:            true,
		PurgeNVMeCrypto:  c.NVMeCrypto && c.Reinitialize,
		PurgeNVMeBlock:   c.NVMeBlock && c.Reinitialize,
		PurgeATA:         c.ATASecurity && !c.ATAFrozen && !c.ATALocked,
		PurgeATAEnhanced: c.ATAEnhanced && !c.ATAFrozen && !c.ATALocked,
	}
	var warn []string
	if c.ATASecurity && c.ATAFrozen {
		warn = append(warn, "Sécurité ATA gelée par le BIOS : purge ATA indisponible (veille puis réveil, ou branchement à chaud).")
	}
	if req == "" || req == Auto {
		for _, m := range []Method{PurgeNVMeCrypto, PurgeNVMeBlock, PurgeATAEnhanced, PurgeATA} {
			if avail[m] {
				return m, warn, nil
			}
		}
		req = Clear
	}
	ok, known := avail[req]
	if !known {
		return "", warn, fmt.Errorf("méthode inconnue : %s", req)
	}
	if !ok {
		return "", warn, fmt.Errorf("méthode %s non disponible sur ce support", req)
	}
	if req == Clear && (info.Media == device.MediaSSD || info.Media == device.MediaNVMe || info.Media == device.MediaUSB) {
		warn = append(warn, "Écrasement (Clear) sur mémoire flash : les zones de réserve ne sont pas atteintes ; NIST 800-88 recommande une purge matérielle avant réemploi hors de l'organisation.")
	}
	return req, warn, nil
}

// Options d'exécution.
type Options struct {
	Method      Method
	Pattern     string  // clear : zero | random
	SampleRatio float64 // part des secteurs vérifiés (défaut 0,001)
	MinSamples  int     // défaut 64
	MaxSamples  int     // défaut 100 000
	Progress    func(pct int, label string)
}

// Sample est un secteur vérifié.
type Sample struct {
	Offset int64  `json:"offset"`
	Before string `json:"before"` // SHA-256 avant effacement
	After  string `json:"after"`
	Blank  bool   `json:"blank"` // secteur uniforme (00 ou FF) avant effacement
	State  string `json:"state"` // ok | fail | indetermine
}

// Result est le compte rendu d'un effacement.
type Result struct {
	Method        Method    `json:"method"`
	Level         string    `json:"level"`
	Pattern       string    `json:"pattern,omitempty"`
	Seed          string    `json:"seed,omitempty"`
	Started       time.Time `json:"started"`
	Ended         time.Time `json:"ended"`
	BytesWritten  int64     `json:"bytes_written"`
	Samples       []Sample  `json:"samples"`
	Verified      int       `json:"verified"`
	Failed        int       `json:"failed"`
	Indeterminate int       `json:"indeterminate"`
	Passed        bool      `json:"passed"`
	Error         string    `json:"error,omitempty"`
}

// Estimate renvoie une durée indicative.
func Estimate(info device.Info, m Method) time.Duration {
	switch m {
	case PurgeNVMeCrypto:
		return 2 * time.Minute
	case PurgeATA, PurgeATAEnhanced:
		if info.Caps.ATAEraseMin > 0 {
			return time.Duration(info.Caps.ATAEraseMin) * time.Minute
		}
	}
	rate := 120e6 // HDD, octets/s
	switch info.Media {
	case device.MediaSSD:
		rate = 400e6
	case device.MediaNVMe:
		rate = 1000e6
	case device.MediaUSB:
		rate = 30e6
	case device.MediaImage:
		rate = 500e6
	}
	return time.Duration(float64(info.Size) / rate * float64(time.Second))
}

// Offsets renvoie les secteurs échantillonnés : premier, dernier, quartiles
// et tirage aléatoire (graine fournie), triés et sans doublon.
func Offsets(size int64, sector int, o Options, seed [32]byte) []int64 {
	n := size / int64(sector)
	if n <= 0 {
		return nil
	}
	ratio, min, max := o.SampleRatio, o.MinSamples, o.MaxSamples
	if ratio <= 0 {
		ratio = 0.001
	}
	if min <= 0 {
		min = 64
	}
	if max <= 0 {
		max = 100000
	}
	want := int64(float64(n) * ratio)
	want = clamp(want, int64(min), int64(max))
	if want > n {
		want = n
	}
	set := map[int64]bool{0: true, n - 1: true, n / 4: true, n / 2: true, 3 * n / 4: true}
	r := mrand.New(mrand.NewChaCha8(seed))
	for int64(len(set)) < want {
		set[r.Int64N(n)] = true
	}
	out := make([]int64, 0, len(set))
	for s := range set {
		out = append(out, s*int64(sector))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func clamp(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

const block = 1 << 20

// patternBlock remplit buf avec le motif du bloc d'index i.
func patternBlock(buf []byte, pattern string, seed [32]byte, i int64) {
	if pattern != "random" {
		clear(buf)
		return
	}
	var s [32]byte
	h := sha256.New()
	h.Write(seed[:])
	binary.Write(h, binary.LittleEndian, i)
	copy(s[:], h.Sum(nil))
	mrand.NewChaCha8(s).Read(buf)
}

func blank(b []byte) bool {
	for _, c := range b {
		if c != b[0] {
			return false
		}
	}
	return len(b) > 0 && (b[0] == 0 || b[0] == 0xFF)
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Execute efface le support (ouvert en écriture) et vérifie.
func Execute(ctx context.Context, dev device.Device, o Options) (*Result, error) {
	info := dev.Info()
	if o.Pattern == "" {
		o.Pattern = "zero"
	}
	var seed [32]byte
	rand.Read(seed[:])
	res := &Result{Method: o.Method, Level: o.Method.Level(), Started: time.Now().UTC(), Seed: hex.EncodeToString(seed[:])}
	prog := func(p int, l string) {
		if o.Progress != nil {
			o.Progress(p, l)
		}
	}
	// 1. Échantillon avant effacement.
	sec := make([]byte, info.SectorSize)
	for _, off := range Offsets(info.Size, info.SectorSize, o, seed) {
		if _, err := dev.ReadAt(sec, off); err != nil {
			return res, fail(res, fmt.Errorf("lecture avant effacement à %d : %w", off, err))
		}
		res.Samples = append(res.Samples, Sample{Offset: off, Before: sum(sec), Blank: blank(sec)})
	}
	prog(5, "sample")
	// 2. Effacement.
	switch o.Method {
	case Clear:
		res.Pattern = o.Pattern
		buf := make([]byte, block)
		for i := int64(0); i*block < info.Size; i++ {
			if err := ctx.Err(); err != nil {
				return res, fail(res, fmt.Errorf("interrompu après %d octets : support PARTIELLEMENT effacé : %w", res.BytesWritten, err))
			}
			n := int64(block)
			if rest := info.Size - i*block; rest < n {
				n = rest
			}
			patternBlock(buf, o.Pattern, seed, i)
			w, err := dev.WriteAt(buf[:n], i*block)
			res.BytesWritten += int64(w)
			if err != nil {
				return res, fail(res, fmt.Errorf("écriture à %d : %w", i*block, err))
			}
			if i%64 == 0 {
				prog(5+int(85*res.BytesWritten/info.Size), "clear")
			}
		}
	case PurgeNVMeCrypto, PurgeNVMeBlock, PurgeATA, PurgeATAEnhanced:
		prog(10, "purge")
		if err := dev.Purge(ctx, o.Method.purge()); err != nil {
			return res, fail(res, fmt.Errorf("purge %s : %w", o.Method, err))
		}
	default:
		return res, fail(res, fmt.Errorf("méthode %q", o.Method))
	}
	prog(90, "verify")
	// 3. Vérification.
	full := make([]byte, block)
	for i := range res.Samples {
		s := &res.Samples[i]
		if _, err := dev.ReadAt(sec, s.Offset); err != nil {
			return res, fail(res, fmt.Errorf("lecture de contrôle à %d : %w", s.Offset, err))
		}
		s.After = sum(sec)
		switch {
		case o.Method == Clear:
			b := s.Offset / block
			patternBlock(full, o.Pattern, seed, b)
			in := s.Offset - b*block
			if sum(full[in:in+int64(info.SectorSize)]) == s.After {
				s.State = "ok"
			} else {
				s.State = "fail"
			}
		case s.After != s.Before:
			s.State = "ok"
		case s.Blank:
			s.State = "indetermine"
		default:
			s.State = "fail"
		}
		switch s.State {
		case "ok":
			res.Verified++
		case "fail":
			res.Failed++
		default:
			res.Indeterminate++
		}
	}
	res.Ended = time.Now().UTC()
	res.Passed = res.Failed == 0 && res.Verified > 0
	if res.Failed == 0 && res.Verified == 0 {
		res.Error = "support vierge avant effacement : vérification indéterminée"
	}
	prog(100, "done")
	return res, nil
}

func fail(res *Result, err error) error {
	res.Ended = time.Now().UTC()
	res.Error = err.Error()
	res.Passed = false
	return err
}

// ErrRefused : support interdit à l'effacement.
var ErrRefused = errors.New("support refusé")

// Refusals renvoie les raisons d'interdire l'effacement du support.
// outVolume : volume (lettre) du dossier de sortie, exeVolume : celui de l'exe.
func Refusals(info device.Info, outVolume, exeVolume string) []string {
	var r []string
	if info.System {
		r = append(r, "disque système ou de démarrage (portant Windows, la sortie ou l'exécutable) : effacement impossible depuis ce Windows ; utiliser WinPE ou brancher le disque sur un autre poste")
	}
	for _, v := range info.Volumes {
		if v != "" && (equalVol(v, outVolume) || equalVol(v, exeVolume)) {
			r = append(r, "le disque porte le dossier de sortie ou l'exécutable de rabot ("+v+")")
		}
	}
	if info.Size <= 0 {
		r = append(r, "taille du support inconnue")
	}
	if info.Caps.ATALocked {
		r = append(r, "disque verrouillé par un mot de passe ATA")
	}
	return r
}

func equalVol(a, b string) bool {
	if len(a) < 2 || len(b) < 2 {
		return false
	}
	return a[:2] == b[:2] || (a[0]|0x20 == b[0]|0x20 && a[1] == ':' && b[1] == ':')
}
