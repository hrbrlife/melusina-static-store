#!/usr/bin/env bash
# Build the review as a single offline file, including typography and artwork.
set -euo pipefail
if [ "$#" != 3 ]; then
  echo "Usage: $0 compiled-price-book.json shell-checkout output.html" >&2
  exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
public="$2/shell/public"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/pricing/preview" "$work/src"
ln -s "${STORE_NODE_MODULES:-$root/node_modules}" "$work/node_modules"
cp "$root/src/"{PlanComparison.jsx,plan-comparison.css,ultra-engraving.svg,price-summary.mjs,account-pricing.mjs} "$work/src/"
cp "$root/pricing/preview/"{main.jsx,site.css,index.html} "$public/pearl-bay.svg" "$work/pricing/preview/"
cp "$1" "$work/pricing/preview/book.json"
(cd "$work"; node_modules/.bin/vite build pricing/preview --base=./)
python3 - "$work/pricing/preview/dist" "$public/fonts" "$3" <<'RENDER'
from pathlib import Path
import base64, re, sys

dist, fonts, target = map(Path, sys.argv[1:])
page = (dist / 'index.html').read_text()
styles, = (dist / 'assets').glob('*.css')
script, = (dist / 'assets').glob('*.js')
css = ''
for weight, face in enumerate(['Regular', 'Medium', 'SemiBold', 'Bold'], 4):
    data = base64.b64encode((fonts / f'Inter-{face}.woff2').read_bytes()).decode()
    css += f'@font-face{{font-family:Inter;font-weight:{weight * 100};src:url(data:font/woff2;base64,{data}) format("woff2");}}'
js = script.read_text().replace('</script', r'<\/script')
page = re.sub('<(link|script)[^>]*assets/.*?>(</script>)?', '', page)
page = page.replace('/* FONTS */', css + styles.read_text())
target.write_text(page.replace('</body>', '<script type="module">' + js + '</script></body>'))
RENDER
