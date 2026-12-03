// Package device abstrait un support de stockage à effacer : disque physique
// Windows ou fichier image (tests, démonstration). Rien ici n'écrit tant que
// l'appelant n'a pas ouvert le support en écriture.
package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Media est la nature du support.
type Media string

const (
	MediaHDD   Media = "hdd"
	MediaSSD   Media = "ssd"
	MediaNVMe  Media = "nvme"
	MediaUSB   Media = "usb"
	MediaImage Media = "image"
	MediaOther Media = "other"
)

// Caps sont les capacités d'effacement matérielles détectées.
type Caps struct {
	ATASecurity    bool   `json:"ata_security"`   // SECURITY ERASE UNIT pris en charge
	ATAEnhanced    bool   `json:"ata_enhanced"`   // effacement « enhanced » pris en charge
	ATAFrozen      bool   `json:"ata_frozen"`     // sécurité gelée par le BIOS
	ATALocked      bool   `json:"ata_locked"`     // disque verrouillé par mot de passe
	ATAEraseMin    int    `json:"ata_erase_min"`  // durée annoncée (minutes)
	NVMeSanitize   bool   `json:"nvme_sanitize"`  // commande Sanitize disponible
	NVMeCrypto     bool   `json:"nvme_crypto"`    // Sanitize : effacement cryptographique
	NVMeBlock      bool   `json:"nvme_block"`     // Sanitize : effacement de blocs
	NVMeOverwrite  bool   `json:"nvme_overwrite"` // Sanitize : écrasement
	Reinitialize   bool   `json:"reinitialize"`   // IOCTL_STORAGE_REINITIALIZE_MEDIA utilisable
	DetectionError string `json:"detection_error,omitempty"`
}

// Info décrit un support.
type Info struct {
	ID         string   `json:"id"` // PhysicalDrive1, ou chemin de l'image
	Path       string   `json:"path"`
	Model      string   `json:"model"`
	Serial     string   `json:"serial"`
	Firmware   string   `json:"firmware"`
	Bus        string   `json:"bus"`
	Media      Media    `json:"media"`
	Size       int64    `json:"size"`
	SectorSize int      `json:"sector_size"`
	System     bool     `json:"system"` // porte le volume système ou de démarrage
	Removable  bool     `json:"removable"`
	Volumes    []string `json:"volumes,omitempty"` // lettres ou points de montage
	BitLocker  bool     `json:"bitlocker,omitempty"`
	Caps       Caps     `json:"caps"`
}

// Purge est une méthode d'effacement matérielle.
type Purge string

const (
	PurgeNVMeCrypto  Purge = "nvme-crypto"
	PurgeNVMeBlock   Purge = "nvme-block"
	PurgeATA         Purge = "ata"
	PurgeATAEnhanced Purge = "ata-enhanced"
)

// ErrUnsupported : le support ne prend pas en charge l'opération.
var ErrUnsupported = errors.New("opération non prise en charge par ce support")

// Device est un support ouvert.
type Device interface {
	Info() Info
	ReadAt(p []byte, off int64) (int, error)
	// WriteAt n'est disponible que sur un support ouvert en écriture.
	WriteAt(p []byte, off int64) (int, error)
	// Purge lance un effacement matériel et attend sa fin.
	Purge(ctx context.Context, m Purge) error
	Close() error
}

// Enumerator liste et ouvre les supports du système.
type Enumerator interface {
	List() ([]Info, error)
	// Open ouvre le support ; write : verrouille et démonte ses volumes.
	Open(id string, write bool) (Device, error)
}

// Normalize accepte « 1 », « PhysicalDrive1 », « \\.\PhysicalDrive1 ».
func Normalize(id string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(id, `\\.\`), `//./`)
	if s != "" && strings.Trim(s, "0123456789") == "" {
		return "PhysicalDrive" + s
	}
	for _, p := range []string{"physicaldrive", "PHYSICALDRIVE"} {
		if strings.HasPrefix(s, p) {
			return "PhysicalDrive" + s[len(p):]
		}
	}
	return s
}

// Find renvoie l'info du support id dans la liste.
func Find(list []Info, id string) (Info, error) {
	id = Normalize(id)
	for _, i := range list {
		if strings.EqualFold(i.ID, id) {
			return i, nil
		}
	}
	return Info{}, fmt.Errorf("support introuvable : %s", id)
}

// HumanSize rend une taille en Go/To décimaux (comme les fabricants).
func HumanSize(n int64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.2f To", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.1f Go", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f Mo", float64(n)/1e6)
	}
	return fmt.Sprintf("%d o", n)
}
