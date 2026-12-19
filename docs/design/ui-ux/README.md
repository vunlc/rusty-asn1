# UI/UX design

Mockups of the Rusty ASN.1 interface in the Patina design language. Covers M1 and early M2/M3 previews.

- `rusty-asn1-ui-ux.pptx`: the 19-slide walkthrough deck.
- `mockups/`: the 25 screens as PNG, numbered in deck order.
- `source/`: the generators. Screens are drawn as SVG by Python and rendered with `resvg`. The deck is assembled with pptxgenjs.

## Rebuilding

Requirements: Python 3 with Pillow, `resvg` in `~/.cargo/bin`, and Node.js.

```sh
cd docs/design/ui-ux/source
python3 screens.py          # every screen → out/svg, out/png (or name screens to render a subset)
npm install                 # pptxgenjs
node build.js               # out/png → deck.pptx
```

Fonts and the app icon come from `assets/` in this repository. `out/`, `node_modules/` and the built `deck.pptx` are ignored. Copy the results into `mockups/` and `rusty-asn1-ui-ux.pptx` when they change.
