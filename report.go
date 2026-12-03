package main

import (
	"fmt"

	"github.com/maxb1906/rabot/internal/cert"
	"github.com/maxb1906/rabot/internal/device"
	"github.com/maxb1906/socle/v2/cli/page"
)

type cliReport struct {
	title   string
	headers []string
	rows    [][]string
	kv      [][2]string
}

func (r cliReport) doc() *page.Document {
	s := page.Section{ID: "main", Title: r.title}
	if r.kv != nil {
		s.Blocks = append(s.Blocks, page.Block{KV: r.kv})
	}
	if r.headers != nil {
		s.Blocks = append(s.Blocks, page.Block{Table: &page.Table{Headers: r.headers, Rows: r.rows}})
	}
	return &page.Document{Title: r.title, Sections: []page.Section{s}}
}

// certificateDoc rend le certificat (report.html) : imprimable, signatures.
func certificateDoc(c *cert.Certificate) *page.Document {
	m := c.Media
	sig := "non signé"
	if c.Signature != "" {
		sig = "Ed25519, clé " + c.PublicKey
	}
	verdict := "CONFORME"
	if c.Result != "conforme" {
		verdict = "NON CONFORME"
	}
	return &page.Document{Title: "Certificat d'effacement " + c.ID, Subtitle: c.Standard, Verdict: verdict, Sections: []page.Section{
		{ID: "support", Title: "Support", Blocks: []page.Block{{KV: [][2]string{
			{"Modèle", m.Model}, {"Numéro de série", m.Serial}, {"Firmware", m.Firmware}, {"Bus / type", m.Bus + " / " + string(m.Media)},
			{"Capacité", fmt.Sprintf("%s (%d octets, secteurs de %d)", device.HumanSize(m.Size), m.Size, m.SectorSize)}, {"Identifiant", m.ID}}}}},
		{ID: "effacement", Title: "Effacement", Blocks: []page.Block{{KV: [][2]string{
			{"Norme", c.Standard}, {"Niveau", c.Level}, {"Méthode", string(c.Method)}, {"Motif", c.Pattern},
			{"Début", c.Started.Format("2006-01-02 15:04:05 MST")}, {"Fin", c.Ended.Format("2006-01-02 15:04:05 MST")},
			{"Vérification", c.Verification}, {"Échantillons", fmt.Sprintf("%d vérifiés, %d en échec, %d indéterminés", c.Verified, c.Failed, c.Indeterminate)},
			{"Empreinte des échantillons", c.SamplesSHA256}, {"Résultat", verdict}, {"Erreur", c.Error}}}}},
		{ID: "intervention", Title: "Intervention", Blocks: []page.Block{
			{KV: [][2]string{{"Certificat", c.ID}, {"Outil", c.Tool + " " + c.Version}, {"Poste d'effacement", c.Host}, {"Client", c.Customer}, {"Ticket", c.Ticket}, {"Signature", sig}}},
			{Signatures: []string{"Opérateur : " + c.Operator, "Validateur : " + c.Validator}}}},
	}}
}
