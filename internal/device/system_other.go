//go:build !windows

package device

import "errors"

type noSystem struct{}

// System renvoie l'énumérateur du système : disques physiques sous Windows
// seulement (ailleurs, seules les images sont utilisables).
func System() Enumerator { return noSystem{} }

var errWindowsOnly = errors.New("disques physiques : Windows uniquement (utiliser --image)")

func (noSystem) List() ([]Info, error)             { return nil, errWindowsOnly }
func (noSystem) Open(string, bool) (Device, error) { return nil, errWindowsOnly }
