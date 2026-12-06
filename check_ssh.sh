#!/bin/sh
# ==============================================================================
# Datei:        check_ssh.sh
# Beschreibung: POSIX SSH Key Auditor mit Quellen-Referenzen (Dez 2026 | BSI TR-02102, NIST IR 8547, OpenSSH)
# Autor:        Martin Michel <martin@mmdev.app>
# Datum:        2026-12-06
# Version:      1.0.0
# ==============================================================================
#
# Copyright (C) 2026 Martin Michel
#
# Dieses Programm ist freie Software: Sie können es unter den Bedingungen
# der GNU General Public License, wie von der Free Software Foundation,
# Version 3 der Lizenz oder (nach Ihrer Wahl) jeder neueren
# veröffentlichten Version, weiterverbreiten und/oder modifizieren.
#
# Dieses Programm wird in der Hoffnung bereitgestellt, dass es nützlich sein wird,
# jedoch OHNE JEDE GEWÄHR, sogar ohne die implizite Gewähr der
# MARKTFÄHIGKEIT oder EIGNUNG FÜR EINEN BESTIMMTEN ZWECK.
# Siehe die GNU General Public License für weitere Details.
#
# Sie sollten eine Kopie der GNU General Public License zusammen mit diesem
# Programm erhalten haben. Wenn nicht, siehe <https://gnu.org>.
#
# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================

# Nutzung: ./check_ssh_keys.sh [-q] [verzeichnis]

QUIET=0
if [ "$1" = "-q" ]; then
    QUIET=1
    shift
fi

SSH_DIR="${1:-$HOME/.ssh}"

[ -d "$SSH_DIR" ] || { printf "Error: '%s' not found\n" "$SSH_DIR" >&2; exit 1; }
command -v ssh-keygen >/dev/null 2>&1 || { printf "Error: ssh-keygen missing\n" >&2; exit 1; }

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    RED=$(printf '\033[1;31m')
    YEL=$(printf '\033[1;33m')
    GRN=$(printf '\033[1;32m')
    CYN=$(printf '\033[0;36m')
    DIM=$(printf '\033[2m')
    RST=$(printf '\033[0m')
else
    RED=""; YEL=""; GRN=""; CYN=""; DIM=""; RST=""
fi

needs_upgrade=0

for file in "$SSH_DIR"/*; do
    [ -f "$file" ] || continue

    case "$(basename "$file")" in
        config|known_hosts*|authorized_keys*|*.log|*.bak) continue ;;
    esac

    info=$(ssh-keygen -l -f "$file" 2>/dev/null) || continue
    bits=$(printf "%s" "$info" | awk '{print $1}')
    algo=$(printf "%s" "$info" | sed -n 's/.*(\([^)]*\))$/\1/p')

    case "$algo" in
        *ECDSA*)
            if [ "$bits" -lt 256 ]; then
                col="$RED"; sev="CRIT"; needs_upgrade=1
                msg="ECDSA-$bits | Unter 250-Bit-Minimum [BSI TR-02102-1] -> Sofort auf P-384 wechseln"
            elif [ "$bits" -eq 256 ]; then
                col="$YEL"; sev="WARN"; needs_upgrade=1
                msg="ECDSA-256 | 256b-Kurve abgeloest wegen KI-Kryptoanalyse-Risiko [OpenSSH Dez 2026] & PQC-Frist 2030 [NIST IR 8547] -> Upgrade auf P-384"
            else
                col="$GRN"; sev="OK  "
                msg="ECDSA-$bits | Aktueller Standard [OpenSSH Dez 2026], >=250b konform bis 2031 [BSI TR-02102-1], PQC-Wechsel bis 2035 [NIST IR 8547]"
            fi ;;
        *MLDSA*|*ML-DSA*|*PQ*)
            col="$GRN"; sev="OK  "
            msg="$algo | Quantensichere Hybrid-Signatur [BSI TR-02102-1 & NIST FIPS 204 / IR 8547]" ;;
        *DSA*)
            col="$RED"; sev="CRIT"; needs_upgrade=1
            msg="DSA ($bits) | Veraltetes Verfahren, generell unzulaessig [BSI TR-02102-1 & NIST SP 800-131A] -> Loeschen & P-384 nutzen" ;;
        *RSA*)
            if [ "$bits" -lt 3000 ]; then
                col="$YEL"; sev="WEAK"; needs_upgrade=1
                msg="RSA-$bits | Unter 3000-Bit-Minimum [BSI TR-02102-1] & 112-Bit-Auslauf [NIST SP 800-57] -> Auf P-384 wechseln"
            else
                col="$YEL"; sev="WARN"; needs_upgrade=1
                msg="RSA-$bits | Klassisch nur bis 2031 [BSI TR-02102-1] bzw. 2030/35 [NIST IR 8547] -> Migration auf P-384 / ML-DSA planen"
            fi ;;
        *ED25519*)
            col="$YEL"; sev="WARN"; needs_upgrade=1
            msg="Ed25519 (256b) | Als Standard abgeloest wegen 256b-ECC-Risiko [OpenSSH Dez 2026] & PQC-Frist 2030 [NIST IR 8547] -> Upgrade auf P-384" ;;
        *)
            col="$CYN"; sev="INFO"
            msg="$algo ($bits) | Manuelle Pruefung gegen [BSI TR-02102-4] erforderlich" ;;
    esac

    [ "$QUIET" -eq 1 ] && [ "$sev" = "OK  " ] && continue

    printf "%s[%s]%s %-24s %s|%s %s\n" \
        "$col" "$sev" "$RST" \
        "$(basename "$file")" \
        "$DIM" "$RST" "$msg"
done

if [ "$needs_upgrade" -eq 1 ]; then
    printf "\n%s=== QUELLEN DER BEWERTUNG ===%s\n" "$CYN" "$RST"
    printf "  * [BSI TR-02102-1/-4]  https://bund.de (Mindestlaengen RSA >=3000b, ECC >=250b bis 2031)\n"
    printf "  * [NIST IR 8547]       https://csrc.nist.gov/pubs/ir/8547/final (Klassische Keys ab 2030 deprecated, 2035 disallowed)\n"
    printf "  * [OpenSSH Dez 2026]   https://github.com (Default von Ed25519 auf ECDSA P-384)\n"

    printf "\n%s=== ANLEITUNG: NEUE KEYS ERSTELLEN & VERTEILEN (NUR INFO) ===%s\n" "$CYN" "$RST"
    printf "1. Neuen Key erzeugen:\n"
    printf "   Universell (Server/Cloud/GitHub):  ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa\n"
    printf "   Post-Quanten (OpenSSH >= 10.6):    ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519\n\n"
    printf "2. Public Key auf Zielsysteme ausrollen (nutzt bestehenden Zugang):\n"
    printf "   ssh-copy-id -i ~/.ssh/id_ecdsa.pub user@zielserver\n"
    printf "   (Ohne ssh-copy-id: cat ~/.ssh/id_ecdsa.pub | ssh user@zielserver \"mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys\")\n\n"
    printf "3. Login isoliert mit neuem Key testen:\n"
    printf "   ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ecdsa user@zielserver\n\n"
    printf "4. Alten Key abloesen:\n"
    printf "   - Auf Zielservern/GitHub die alte Zeile aus ~/.ssh/authorized_keys entfernen\n"
    printf "   - In ~/.ssh/config unter 'Host *' setzen: IdentityFile ~/.ssh/id_ecdsa + IdentitiesOnly yes\n"
    printf "   - Alten Key lokal markieren: ssh-keygen -c -C 'DEPRECATED' -f ~/.ssh/<alter_key>\n"
fi
