# Rabot

**Effacement sécurisé certifié des supports de stockage — suite [Établi](https://github.com/maxb1906/etabli) (intervention).**

Nom provisoire (autres propositions : Varlope, Racloir). Cadrage : `docs/cadrages/rabot.md` de l'espace des pistes.

Rabot efface un disque selon NIST SP 800-88 (Clear ou Purge), vérifie le résultat par échantillonnage et remet un
**certificat d'effacement signé** (Ed25519), livrable RGPD du scénario « Remise d'un poste recyclé ».

| Méthode | Niveau NIST | Mécanisme |
|---|---|---|
| `purge-nvme-crypto`, `purge-nvme-block` | Purge | Sanitize NVMe (`IOCTL_STORAGE_REINITIALIZE_MEDIA`, Windows 10 1903+) |
| `purge-ata-enhanced`, `purge-ata` | Purge | ATA SECURITY ERASE UNIT (`IOCTL_ATA_PASS_THROUGH`) |
| `clear` | Clear | écrasement d'une passe (zéro ou aléatoire), contrôle du motif |
| `auto` (défaut) | | la purge matérielle la plus forte disponible, sinon `clear` |

## Garde-fous

- Simulation par défaut ; l'effacement exige `--apply` **et** `--confirm-serial <numéro de série lu sur le disque>`.
- Toujours refusés : disque système ou de démarrage, disque portant la sortie ou `rabot.exe`, disque verrouillé.
  Pour effacer le disque d'un poste : WinPE, ou disque branché sur un autre poste (dock USB, en sachant que certains
  ponts USB bloquent les commandes de purge).
- Jamais d'effacement depuis une console ni à distance : le profil `suite` est `inventaire` (lecture seule).
- Vérification : échantillon de secteurs (0,1 % par défaut, au moins 64 : premier, dernier, quartiles, tirage aléatoire)
  hachés avant et après. Clear : chaque échantillon doit porter le motif. Purge : aucun échantillon non vierge ne doit être
  resté identique. Échec → certificat « NON CONFORME », code 2.

## Utilisation

```bat
rabot keygen                                   REM une fois par atelier : rabot-data\cle\rabot.key + rabot.pub
rabot list                                     REM supports, capacités, méthode retenue, refus
rabot erase 2                                  REM simulation (PhysicalDrive2)
rabot erase 2 --apply --confirm-serial S3Z9NB0K123456 --operator "M. Dupont" --ticket T-1234
rabot verify rapports\rabot_…\artefacts\certificat.json --trusted rabot.pub
rabot erase --image essai.img --emulate nvme --apply --confirm-serial IMG-…   REM démonstration sur fichier
```

Sorties (`--out`) : `result.json` v2 (journal), `report.html` (certificat imprimable), `ticket.md`,
`artefacts/certificat.json` (signé), `artefacts/echantillons.json`. Codes : 0 conforme, 2 non conforme, 3 erreur,
6 refusé, 7 mauvaise utilisation.

## Développement

`make all` (gofmt, vet Linux/Windows, tests, compilation windows/amd64 et arm64). Les tests n'effacent que des fichiers
images ; le code des disques physiques est validé par compilation et par la recette (`docs/RECETTE.md`).

Licence GPL-3.0.
