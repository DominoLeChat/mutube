# μTube

MuTube enhances YouTube on Apple TV with [TizenTube Cobalt](https://github.com/reisxd/TizenTubeCobalt)'s userscript,
which removes ads and adds support for features like SponsorBlock.

## Guide rapide (fork DominoLeChat)

1. Installe [uv](https://docs.astral.sh/uv/) et un assembleur : `xcode-select --install` sur macOS,
   `sudo apt install clang` sur Linux/WSL (Windows : `winget install astral-sh.uv LLVM.LLVM`).
2. Récupère toi-même un IPA **déchiffré** de YouTube **4.54.01** (il n'est pas fourni ici).
3. Lance :

   ```bash
   ./build-ipa.sh ~/Téléchargements/YouTube_4.54.01_decrypted.ipa
   ```

   (Windows : `build-ipa.cmd YouTube_4.54.01_decrypted.ipa`). Le script produit `mutube.ipa`, à installer
   avec Sideloadly. Il refuse un IPA chiffré ou d'une autre version, avec un message clair.

Ce que ce fork ajoute par rapport à MuTube (repris du fork Android
[TizenTube Cobalt](https://github.com/DominoLeChat/TizenTubeCobalt)) :

- **TizenTube marche même quand jsDelivr est en panne** : le userscript est chargé depuis
  `cdn.jsdelivr.net`, puis `fastly.jsdelivr.net`, `gcore.jsdelivr.net`, puis `unpkg.com`. Si aucun ne répond,
  l'app lance la copie de TizenTube intégrée à l'IPA au moment du build (dernière version publiée sur npm,
  GPL-3.0, licence jointe dans l'app sous `TizenTube-LICENSE.txt`). `--userscript none` construit sans copie.
- Le userscript peut venir du cache HTTP (jeton renouvelé toutes les 6 h au lieu de chaque lancement).
- **AV1 évité** : aucune Apple TV ne décode l'AV1 en matériel, YouTube prend donc VP9 ou H.264
  (`AVOID_AV1` dans `inject.js`).
- **Meilleur flux audio** : garde le flux AAC/Opus au plus haut débit de chaque piste (256 kb/s Premium
  quand il est proposé). Interrupteur « Meilleur flux audio » dans le panneau de réglages du lecteur.
- **Surimpression de débogage** (« Surimpression de débogage » dans le panneau de réglages du lecteur) :
  codec, résolution, i/s, itag, débits mesurés et annoncés, réseau, images perdues, tampon, flux audio,
  modèle d'Apple TV, limites actives et source du userscript.

Non portable sur Apple TV (code natif Cobalt Android sans équivalent sans IPA source) : le moteur audio
(égaliseur, basses, aigus recréés, normalisation/limiteur), les statistiques natives de la surimpression
(décodeur, CPU, synchro image/son), la mise à jour intégrée, le réglage de performance par appareil et le
correctif GL du Shield 32 bits.

## Setup

MuTube has been tested with YouTube 4.54.01 on Apple TV HD and Apple TV 4K (1st and 3rd generations).

### Requirements

1. `uv` (used to run `patcher.py` and resolve script dependencies)
2. Xcode Command Line Tools (`xcrun` + `clang` with the AppleTV SDK), or any LLVM `clang` on Linux/Windows
3. A decrypted YouTube IPA

### Build

```bash
make
```

Output: `mutube.ipa`. Or, with the IPA anywhere: `./build-ipa.sh path/to/YouTube.ipa [out.ipa]`.

The build downloads the latest TizenTube userscript from the npm registry and builds it in as a
fallback for when no CDN can be reached (cached in `.cache/`; `--userscript none` or
`--userscript path/to/userScript.js` to change that). When the payload is too big for the
binary's header padding, it goes to a new read-only `__MUTUBE` segment.

Optional printf tracing in stubs:

```bash
make PRINTF_LOGS=1
```

The build removes the IPA's device allowlist to support Apple TV HD. To preserve it:

```bash
make KEEP_SUPPORTED_DEVICES=1
```

Run `make clean` before rebuilding with different options.

## Usage

Sideload the generated `mutube.ipa` onto your Apple TV using a tool like [Sideloadly](https://sideloadly.io/).
Once installed, open the YouTube app and you should see a popup on the top right corner indicating that
TizenTube has loaded successfully.

## Playback limits

MuTube enables higher resolutions, but older devices can fall behind the audio
when decoding demanding formats. It applies these caps automatically:

| Device | Limits |
| --- | --- |
| Apple TV HD | VP9 up to 1080p30 or 720p. Uses H.264 for 1080p60. |
| Apple TV 4K (1st generation) | Allows 1440p60 and 4K30, but blocks 4K60. HDR allows 1080p60, 1440p30 and 4K30. |
| Apple TV 4K (2nd and 3rd generations) | No additional caps. |
| Unrecognized models | Same general caps as the 4K (1st generation). |

Known issues:

- 4K (1st generation): 4K30 HDR can still hitch. Set `BLOCK_4K_HDR = true` in
  `inject.js` to cap HDR at 1440p; it defaults to `false`.
- 4K (2nd and 3rd generations): audio sync issues are still reported, including
  videos over an hour long on the 3rd generation.

For device-detection debugging, set `SHOW_BANNER = true` in `inject.js` to show
the detected model and active caps for 15 seconds after launch. The banner
appears automatically on unrecognized models.
