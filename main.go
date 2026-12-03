// Rabot — effacement sécurisé certifié des supports de stockage (NIST SP
// 800-88 : Clear, Purge), avec vérification par échantillonnage et
// certificat signé. Lecture seule sauf « erase --apply --confirm-serial ».
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/maxb1906/rabot/internal/cert"
	"github.com/maxb1906/rabot/internal/device"
	"github.com/maxb1906/rabot/internal/wipe"
	"github.com/maxb1906/socle/v2/cli"
	"github.com/maxb1906/socle/v2/datadir"
	i18n "github.com/maxb1906/socle/v2/i18n/named"
	"github.com/maxb1906/socle/v2/safety"
	"github.com/maxb1906/socle/v2/suite"
)

var version = "dev"

//go:embed locales/*.json
var locales embed.FS

// enumerator est remplaçable dans les tests.
var enumerator = device.System

func t3(fr, nl, en string) suite.Text { return suite.T3(fr, nl, en) }

var imageFlags = []cli.FlagSpec{
	{Name: "image", Kind: "string", Desc: t3("fichier image à utiliser comme support (tests, démonstration)", "imagebestand als medium (tests, demonstratie)", "image file used as the medium (tests, demonstration)")},
	{Name: "emulate", Kind: "string", Desc: t3("image : purge matérielle émulée (nvme, ata)", "image: geëmuleerde hardware-purge (nvme, ata)", "image: emulated hardware purge (nvme, ata)")},
}

func newTool() *cli.Tool {
	t := &cli.Tool{
		Name: "rabot", Title: t3("Rabot", "Rabot", "Rabot"), Version: version, Schema: "rabot/1", Writes: true,
		Bundle: cli.NewBundle(i18n.Sub(locales, "locales")),
		Suite: &cli.SuiteSpec{Domain: "effacement", Scope: suite.ScopeMachine, Profiles: []cli.SuiteProfile{{
			Profile: suite.Profile{ID: "inventaire",
				Label: t3("Inventaire des supports et méthodes d'effacement", "Inventaris van media en wismethoden", "Storage inventory and erasure methods"),
				Admin: suite.AdminRequired, DurationS: 15, Params: map[string]any{},
				Footprint: t3("Lecture seule : propriétés des disques (aucun effacement depuis une console).", "Alleen lezen: schijfeigenschappen (nooit wissen vanuit een console).", "Read-only: disk properties (never erases from a console).")},
			Command: "list",
		}}},
	}
	t.Commands = []*cli.Command{
		{Name: "list", Output: true, Risk: cli.RiskNone, Admin: suite.AdminRequired, Flags: imageFlags,
			Desc: t3("Liste les supports, leurs capacités d'effacement et les refus", "Toont de media, hun wismogelijkheden en weigeringen", "Lists media, their erasure capabilities and refusals"),
			Run:  runList},
		{Name: "erase", Args: "<disque>", Output: true, Writes: true, Risk: cli.RiskHigh, Admin: suite.AdminRequired,
			Desc: t3("Efface un support (simulation sans --apply) et produit le certificat", "Wist een medium (simulatie zonder --apply) en maakt het certificaat", "Erases a medium (simulation without --apply) and produces the certificate"),
			Flags: append([]cli.FlagSpec{
				{Name: "method", Kind: "string", Desc: t3("auto, clear, purge-nvme-crypto, purge-nvme-block, purge-ata, purge-ata-enhanced", "auto, clear, purge-nvme-crypto, purge-nvme-block, purge-ata, purge-ata-enhanced", "auto, clear, purge-nvme-crypto, purge-nvme-block, purge-ata, purge-ata-enhanced")},
				{Name: "pattern", Kind: "string", Desc: t3("motif d'écrasement (zero, random)", "overschrijfpatroon (zero, random)", "overwrite pattern (zero, random)")},
				{Name: "sample", Kind: "string", Desc: t3("part des secteurs vérifiés (défaut 0.001)", "aandeel gecontroleerde sectoren (standaard 0.001)", "share of sectors verified (default 0.001)")},
				{Name: "confirm-serial", Kind: "string", Desc: t3("numéro de série du support (obligatoire avec --apply)", "serienummer van het medium (verplicht met --apply)", "medium serial number (required with --apply)")},
				{Name: "operator", Kind: "string", Desc: t3("opérateur (certificat)", "operator (certificaat)", "operator (certificate)")},
				{Name: "validator", Kind: "string", Desc: t3("validateur (certificat)", "validator (certificaat)", "validator (certificate)")},
				{Name: "ticket", Kind: "string", Desc: t3("ticket (certificat)", "ticket (certificaat)", "ticket (certificate)")},
				{Name: "customer", Kind: "string", Desc: t3("client (certificat)", "klant (certificaat)", "customer (certificate)")},
			}, imageFlags...),
			Run: runErase},
		{Name: "verify", Args: "<certificat.json>", Risk: cli.RiskNone, Admin: suite.AdminNo,
			Flags: []cli.FlagSpec{{Name: "trusted", Kind: "string", Desc: t3("clé publique de confiance (rabot.pub)", "vertrouwde publieke sleutel (rabot.pub)", "trusted public key (rabot.pub)")}},
			Desc:  t3("Vérifie la signature d'un certificat", "Controleert de handtekening van een certificaat", "Verifies a certificate signature"),
			Run:   runVerify},
		{Name: "keygen", Risk: cli.RiskNone, Admin: suite.AdminNo,
			Desc: t3("Crée la clé de signature des certificats (rabot-data\\cle)", "Maakt de ondertekeningssleutel (rabot-data\\cle)", "Creates the certificate signing key (rabot-data\\cle)"),
			Run:  runKeygen},
	}
	return t
}

func keyDir() string { return datadir.Sub("rabot", "", "cle") }

// openMedium ouvre une image (--image) ou un disque physique.
func openMedium(c *cli.Context, id string, write bool) (device.Device, error) {
	if img := c.Opts.String("image"); img != "" {
		return device.OpenImage(img, write, device.ImageOptions{Emulate: c.Opts.String("emulate")})
	}
	if id == "" {
		return nil, errors.New("disque à effacer requis (numéro ou PhysicalDriveN ; « rabot list »)")
	}
	return enumerator().Open(id, write)
}

func volumeOf(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.VolumeName(abs)
	}
	return ""
}

func refusals(c *cli.Context, info device.Info) []string {
	exe, _ := os.Executable()
	out := ""
	if c.Out != nil {
		out = c.Out.Root
	}
	r := wipe.Refusals(info, volumeOf(out), volumeOf(exe))
	if info.Media == device.MediaImage && out != "" {
		if rel, err := filepath.Rel(out, info.Path); err == nil && !strings.HasPrefix(rel, "..") {
			r = append(r, "l'image est dans le dossier de sortie")
		}
	}
	return r
}

func capsText(ca device.Caps) string {
	var p []string
	if ca.NVMeSanitize {
		p = append(p, fmt.Sprintf("NVMe Sanitize (crypto %v, bloc %v)", ca.NVMeCrypto, ca.NVMeBlock))
	}
	if ca.ATASecurity {
		s := "ATA Security Erase"
		if ca.ATAEnhanced {
			s += " + enhanced"
		}
		if ca.ATAFrozen {
			s += " (gelé)"
		}
		p = append(p, s)
	}
	if ca.DetectionError != "" {
		p = append(p, "détection : "+ca.DetectionError)
	}
	if len(p) == 0 {
		return "écrasement seulement"
	}
	return strings.Join(p, " ; ")
}

func runList(c *cli.Context) (*cli.Outcome, error) {
	var list []device.Info
	oc := &cli.Outcome{}
	if c.Opts.String("image") != "" {
		d, err := openMedium(c, "", false)
		if err != nil {
			return nil, err
		}
		list = append(list, d.Info())
		d.Close()
	} else {
		var err error
		if list, err = enumerator().List(); err != nil {
			oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: t3("Disques physiques non lus : "+err.Error(), "Fysieke schijven niet gelezen: "+err.Error(), "Physical disks not read: "+err.Error())})
		}
	}
	rows := [][]string{}
	for _, i := range list {
		m, warn, _ := wipe.Choose(i, wipe.Auto)
		ref := refusals(c, i)
		state := string(m)
		if len(ref) > 0 {
			state = "refusé : " + strings.Join(ref, " ; ")
		}
		rows = append(rows, []string{i.ID, i.Model, i.Serial, string(i.Media), device.HumanSize(i.Size), strings.Join(i.Volumes, " "), capsText(i.Caps), state})
		for _, w := range warn {
			oc.Findings = append(oc.Findings, suite.Finding{ID: "caps." + i.ID, Severity: suite.SevInfo, Title: t3(i.ID+" : "+w, i.ID+": "+w, i.ID+": "+w)})
		}
	}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d support(s) détecté(s).", len(list)), fmt.Sprintf("%d medium/media gevonden.", len(list)), fmt.Sprintf("%d medium/media found.", len(list)))}
	if len(oc.Gaps) > 0 {
		oc.Status = suite.StatusWarn
	}
	oc.Data = list
	oc.Report = cliReport{title: "Supports et méthodes d'effacement", headers: []string{"Support", "Modèle", "N° de série", "Type", "Taille", "Volumes", "Capacités", "Méthode (auto)"}, rows: rows}.doc()
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-16s %-28s %-20s %-6s %-10s %s\n", r[0], r[1], r[2], r[3], r[4], r[7])
	}
	oc.Text = b.String()
	return oc, nil
}

func runErase(c *cli.Context) (*cli.Outcome, error) {
	id := ""
	if len(c.Opts.Args) > 0 {
		id = c.Opts.Args[0]
	}
	d, err := openMedium(c, id, false)
	if err != nil {
		return nil, err
	}
	info := d.Info()
	d.Close()
	oc := &cli.Outcome{Profile: "erase"}
	if ref := refusals(c, info); len(ref) > 0 {
		oc.Status = suite.StatusRefused
		for i, r := range ref {
			oc.Findings = append(oc.Findings, suite.Finding{ID: fmt.Sprintf("refus.%d", i+1), Severity: suite.SevCritical, Title: t3("Effacement refusé : "+r, "Wissen geweigerd: "+r, "Erasure refused: "+r)})
		}
		oc.Summary = []suite.Text{t3("Support refusé : rien n'a été effacé.", "Medium geweigerd: er is niets gewist.", "Medium refused: nothing was erased.")}
		return oc, nil
	}
	m, warn, err := wipe.Choose(info, wipe.Method(c.Opts.String("method")))
	if err != nil {
		return nil, err
	}
	for i, w := range warn {
		oc.Findings = append(oc.Findings, suite.Finding{ID: fmt.Sprintf("method.warn%d", i+1), Severity: suite.SevMedium, Title: t3(w, w, w)})
	}
	ratio := 0.0
	if s := c.Opts.String("sample"); s != "" {
		if ratio, err = strconv.ParseFloat(s, 64); err != nil || ratio <= 0 || ratio > 1 {
			return nil, fmt.Errorf("--sample : nombre entre 0 et 1 attendu")
		}
	}
	pattern := c.Opts.String("pattern")
	if pattern != "" && pattern != "zero" && pattern != "random" {
		return nil, fmt.Errorf("--pattern : zero ou random")
	}
	target := fmt.Sprintf("%s — %s — n° %s — %s", info.ID, info.Model, info.Serial, device.HumanSize(info.Size))
	var result *wipe.Result
	plan := safety.New("rabot", "Effacement "+info.ID)
	plan.Add(safety.Action{ID: "erase." + string(m), Description: fmt.Sprintf("Effacement %s (%s, NIST 800-88 %s)", m, info.ID, m.Level()),
		Target: target, Destructive: true, NeedsAdmin: info.Media != device.MediaImage,
		Simulate: func(context.Context) ([]string, error) {
			return []string{"durée estimée : " + wipe.Estimate(info, m).Round(1e9).String(), "capacités : " + capsText(info.Caps)}, nil
		},
		Run: func(ctx context.Context) error {
			dev, err := openMedium(c, id, true)
			if err != nil {
				return err
			}
			defer dev.Close()
			if dev.Info().Serial != info.Serial {
				return errors.New("le support a changé depuis la simulation")
			}
			result, err = wipe.Execute(ctx, dev, wipe.Options{Method: m, Pattern: pattern, SampleRatio: ratio,
				Progress: func(p int, l string) { c.Progress(p, l); c.Logf("[%3d %%] %s", p, l) }})
			return err
		}})
	serialOK := c.Opts.String("confirm-serial") != "" && c.Opts.String("confirm-serial") == info.Serial
	confirm := safety.ConfirmFunc(func(context.Context, safety.Summary) (bool, error) { return c.Apply() && serialOK, nil })
	res, err := safety.Execute(c, plan, confirm, nil)
	oc.Journal = res.Entries
	oc.Data = map[string]any{"media": info, "method": m, "plan": res.Summary}
	switch {
	case errors.Is(err, safety.ErrRefused) && !c.Apply():
		oc.Summary = []suite.Text{t3("Simulation : "+target+" serait effacé par "+string(m)+".", "Simulatie: "+target+" zou gewist worden met "+string(m)+".", "Simulation: "+target+" would be erased with "+string(m)+".")}
		oc.Text = res.Summary.Text()
		oc.Report = cliReport{title: "Simulation d'effacement", kv: [][2]string{{"Support", target}, {"Méthode", string(m)}, {"Niveau NIST", m.Level()}, {"Durée estimée", wipe.Estimate(info, m).Round(1e9).String()}, {"Capacités", capsText(info.Caps)}}}.doc()
		return oc, nil
	case errors.Is(err, safety.ErrRefused):
		oc.Status = suite.StatusRefused
		oc.Summary = []suite.Text{t3("Refusé : --confirm-serial doit être exactement « "+info.Serial+" ».", "Geweigerd: --confirm-serial moet exact „"+info.Serial+"” zijn.", "Refused: --confirm-serial must be exactly \""+info.Serial+"\".")}
		return oc, nil
	}
	if result == nil {
		return oc, err
	}
	certif := cert.New(info, result, "rabot", version, c.Host.Name, c.Opts.String("operator"), c.Opts.String("validator"), c.Opts.String("ticket"), c.Opts.String("customer"))
	key, kerr := cert.LoadKey(keyDir())
	switch {
	case kerr != nil:
		return oc, kerr
	case key != nil:
		if err := certif.Sign(key); err != nil {
			return oc, err
		}
	default:
		oc.Findings = append(oc.Findings, suite.Finding{ID: "cert.unsigned", Severity: suite.SevMedium,
			Title: t3("Certificat non signé (aucune clé : « rabot keygen »).", "Certificaat niet ondertekend (geen sleutel: „rabot keygen”).", "Certificate not signed (no key: \"rabot keygen\")."),
			Hint:  t3("Créer la clé une fois par atelier et conserver rabot.pub pour la vérification.", "Maak de sleutel eenmaal per werkplaats en bewaar rabot.pub.", "Create the key once per workshop and keep rabot.pub for verification.")})
	}
	if p, err := c.Out.Artefact("certificat.json"); err == nil {
		b, _ := json.MarshalIndent(certif, "", "  ")
		os.WriteFile(p, b, 0o644)
	}
	if p, err := c.Out.Artefact("echantillons.json"); err == nil {
		b, _ := json.MarshalIndent(result.Samples, "", "  ")
		os.WriteFile(p, b, 0o644)
	}
	oc.Data = map[string]any{"certificate": certif}
	if result.Passed {
		oc.Summary = []suite.Text{t3("Effacement CONFORME ("+string(m)+") : "+target+".", "Wissen CONFORM ("+string(m)+"): "+target+".", "Erasure COMPLIANT ("+string(m)+"): "+target+".")}
	} else {
		oc.Status = suite.StatusFail
		msg := result.Error
		oc.Findings = append(oc.Findings, suite.Finding{ID: "erase.failed", Severity: suite.SevCritical,
			Title: t3(fmt.Sprintf("Effacement NON CONFORME : %d échantillon(s) en échec, %d indéterminé(s). %s", result.Failed, result.Indeterminate, msg),
				fmt.Sprintf("Wissen NIET CONFORM: %d steekproef/steekproeven mislukt, %d onbepaald. %s", result.Failed, result.Indeterminate, msg),
				fmt.Sprintf("Erasure NOT COMPLIANT: %d sample(s) failed, %d indeterminate. %s", result.Failed, result.Indeterminate, msg))})
		oc.Summary = []suite.Text{t3("Effacement NON CONFORME : "+target+".", "Wissen NIET CONFORM: "+target+".", "Erasure NOT COMPLIANT: "+target+".")}
	}
	oc.Report = certificateDoc(certif)
	if err != nil && oc.Status != suite.StatusFail {
		return oc, err
	}
	return oc, nil
}

func runVerify(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) != 1 {
		return nil, errors.New("certificat.json attendu")
	}
	b, err := os.ReadFile(c.Opts.Args[0])
	if err != nil {
		return nil, err
	}
	var ce cert.Certificate
	if err := json.Unmarshal(b, &ce); err != nil {
		return nil, err
	}
	var trusted []byte
	if p := c.Opts.String("trusted"); p != "" {
		if trusted, err = cert.LoadPublic(p); err != nil {
			return nil, err
		}
	}
	if err := ce.Verify(trusted); err != nil {
		return &cli.Outcome{Status: suite.StatusFail, Text: "INVALIDE : " + err.Error() + "\n", Data: map[string]any{"valid": false, "error": err.Error()}}, nil
	}
	return &cli.Outcome{Text: fmt.Sprintf("VALIDE — %s — %s n° %s — %s (%s) — %s\n", ce.ID, ce.Media.Model, ce.Media.Serial, ce.Method, ce.Result, ce.Issued.Format("2006-01-02 15:04")),
		Data: map[string]any{"valid": true, "certificate": ce}}, nil
}

func runKeygen(c *cli.Context) (*cli.Outcome, error) {
	pub, err := cert.Keygen(keyDir())
	if err != nil {
		return nil, err
	}
	return &cli.Outcome{Text: fmt.Sprintf("Clé créée dans %s (empreinte %s). Conserver rabot.pub pour vérifier les certificats.\n", keyDir(), cert.Fingerprint(pub))}, nil
}

func main() { os.Exit(newTool().Main(os.Args[1:])) }
