# Brand assets

Canonical logo and wordmark assets for Songbird, shared with [`songbird-site`](https://github.com/songbird-fw/songbird-site). All SVGs use vector paths only (no external font dependencies).

## Files

| File | Use |
|---|---|
| `songbird-mark.svg` | Primary mark (wall + arm + 3 feathers). Tuned to work on both light (`#f5f2f6` / `#ffffff`) and dark (`#151628`) grounds. Used as the docs logo and SVG favicon. |
| `songbird-wing.svg` | Wing only (without the wall frame, unclipped feather tips). Used as a decorative accent on dark surfaces (e.g. the YAML plate on the website). |
| `songbird-lockup-light.svg` | Mark + custom wordmark for light grounds (`450×120`, 3.75:1). |
| `songbird-lockup-dark.svg` | Mark + custom wordmark for dark grounds (`450×120`, 3.75:1). |
| `songbird-lockup-mono-dark.svg` | Single-color dark lockup (`#151628`). |
| `songbird-lockup-mono-light.svg` | Single-color light lockup (`#efedf4`). |
| `songbird-wordmark-light.svg` | Custom wordmark only for light grounds. |
| `songbird-wordmark-dark.svg` | Custom wordmark only for dark grounds. |
| `songbird-wordmark-mono-dark.svg` | Single-color dark wordmark only (`#151628`). |
| `icon-32.png`, `icon-192.png`, `icon-512.png` | Raster favicons / app icons rendered from `songbird-mark.svg`. |
| `og.jpg` | Social preview card (`1200×630`). |
| `readme-hero.svg`, `readme-hero-narrow.svg` | Header of the README and of the GitHub organisation profile (narrow: phones). |
| `readme-datapath.svg`, `readme-datapath-narrow.svg` | The packet path, same places. A summary of the [data-plane pipeline](../../architecture/dataplane.md#4-pipeline), which is the source. |

The `readme-*` files have their own background, so one file works on GitHub's light and dark themes. Their text is converted to paths.

## Construction

- **Mark:** squared wall frame with a 45° opening; wing arm and 3 split feather bands rising at **24°** with **54°** sheared tips.
- **Wordmark:** lowercase `songbird` set in **Sora 600** (OFL), converted to SVG paths with manual optical kerning (`r–d -1.2`, `s–o -0.4`, `g–b +0.2`, `b–i +0.3`, `i–r +0.3`). The `s` carries a **54°** diagonal slit whose detached tip uses the site magenta (`#d412bb`); the `d` ascender carries a **24°** sheared top cap.

## Palette

Every colored mark element meets ≥ 3.4:1 contrast on both the light page (`#f5f2f6`) and the dark ink ground (`#151628`), so the same mark SVG works on either ground.

| Role | Hex | vs white | vs page (`#f5f2f6`) | vs ink (`#151628`) |
|---|---|---|---|---|
| Ink (text / dark ground) | `#151628` | 17.84:1 | 16.07:1 | 1.00:1 |
| On-ink (light text on dark) | `#efedf4` | 1.16:1 | 1.05:1 | 15.37:1 |
| Wall | `#7675a3` | 4.34:1 | 3.90:1 | 4.11:1 |
| Wing arm | `#745cee` | 4.66:1 | 4.20:1 | 3.83:1 |
| Coverts (inner feathers) | `#8e58f2` / `#af46eb` / `#c739dc` | 4.16–4.35:1 | 3.75–3.92:1 | 4.10–4.29:1 |
| Primaries (outer tips / `s` accent) | `#d412bb` / `#e72395` / `#f13972` | 3.77–4.56:1 | 3.40–4.11:1 | 3.91–4.73:1 |

## Usage notes

- Keep clear space of at least the wordmark x-height around the mark or lockup.
- Recommended minimum size: **24 px** height for the mark (`songbird-mark.svg`) and **32 px** height for the lockup (`songbird-lockup-*.svg`).
- Do not stretch, rotate, add drop shadows/gradients, or recolor individual parts outside the palette above.
