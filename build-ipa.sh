#!/bin/sh
# Builds the MuTube IPA from a decrypted YouTube IPA.
#
#   ./build-ipa.sh YouTube_4.54.01_decrypted.ipa            -> mutube.ipa
#   ./build-ipa.sh YouTube.ipa sortie.ipa                   -> sortie.ipa
#   ./build-ipa.sh YouTube.ipa mutube.ipa --userscript none (other patcher.py options)
#
# Needs uv (https://docs.astral.sh/uv/) and an assembler: Xcode Command Line
# Tools on macOS, clang on Linux/WSL. Everything else is fetched by uv.
set -eu

if [ $# -lt 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  echo "Utilisation : $0 <YouTube.ipa déchiffré> [mutube.ipa] [options de patcher.py]"
  echo "Options utiles : --userscript none|<fichier.js>  --keep-supported-devices  --enable-printf-logs"
  exit 1
fi

in_ipa=$1
shift
out_ipa=mutube.ipa
if [ $# -ge 1 ] && [ "${1#-}" = "$1" ]; then
  out_ipa=$1
  shift
fi

if [ ! -f "$in_ipa" ]; then
  echo "Erreur : fichier introuvable : $in_ipa" >&2
  exit 1
fi
# Absolute paths, since we run from the script's folder.
abs() { case "$1" in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$(pwd)" "$1" ;; esac; }
in_ipa=$(abs "$in_ipa")
out_ipa=$(abs "$out_ipa")

if ! command -v uv >/dev/null 2>&1; then
  echo "Erreur : uv n'est pas installé. Installe-le avec :" >&2
  echo "  curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
  echo "(ou sur macOS : brew install uv), puis relance ce script." >&2
  exit 1
fi
if ! command -v xcrun >/dev/null 2>&1 && ! command -v clang >/dev/null 2>&1; then
  echo "Erreur : il faut un assembleur ARM64." >&2
  echo "  macOS : xcode-select --install" >&2
  echo "  Linux/WSL : sudo apt install clang" >&2
  exit 1
fi

cd "$(dirname "$0")"
uv run patcher.py --in "$in_ipa" --out "$out_ipa" "$@"
echo
echo "IPA prête : $out_ipa"
echo "Installe-la sur l'Apple TV avec Sideloadly (ou un autre outil de sideload)."
