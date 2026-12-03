# Recette Rabot (VM ou poste de test Windows, disques sacrifiables uniquement)

Rien de ce qui touche un disque physique n'a été exécuté sur la devbox (Linux ARM64) : tests sur fichiers images seulement.

| # | Cas | Attendu |
|---|---|---|
| 1 | `rabot list` en administrateur | tous les disques, modèle, n° de série, bus, taille, volumes ; disque système « refusé » |
| 2 | `rabot list` sans élévation | lacune « disques non lus », code 1 |
| 3 | `rabot erase <disque système>` | refus (code 6), rien d'écrit |
| 4 | Disque SATA HDD (dock USB puis SATA interne) : `erase` simulation puis `--apply --confirm-serial` | `purge-ata` si non gelé, sinon `clear` ; certificat conforme |
| 5 | SSD SATA « gelé » par le BIOS | avertissement gelé ; après veille/réveil, `purge-ata-enhanced` proposé |
| 6 | SSD NVMe (Windows 10 1903+/11) | `purge-nvme-crypto` ; vérifier que `IOCTL_STORAGE_REINITIALIZE_MEDIA` aboutit (valeurs SanitizeMode 1/2 à confirmer) |
| 7 | Clé USB / carte SD | `clear`, avertissement mémoire flash |
| 8 | Volume ouvert (Explorateur sur le disque cible) | échec de verrouillage, rien d'écrit |
| 9 | Interruption (Ctrl+C) pendant `clear` | statut partiel, « PARTIELLEMENT effacé », certificat non conforme |
| 10 | `rabot verify` d'un certificat modifié à la main | « INVALIDE » |
| 11 | Mauvais `--confirm-serial` | refus (code 6) |
| 12 | Disque derrière un pont USB qui bloque l'ATA pass-through | détection en erreur affichée, repli `clear` |
| 13 | windows/arm64 (Surface, Snapdragon) : `list` | mêmes résultats |
