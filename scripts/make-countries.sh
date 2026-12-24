#!/bin/bash
# Builds components/countries.geojson.json, the country shapes on the globe. Needs curl, sha256sum and Node.
# Source: Natural Earth 5.1.2 (public domain), the edition that draws borders as India officially does.
set -euo pipefail
out="$(cd "$(dirname "$0")/.." && pwd)/components/countries.geojson.json"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT; cd "$work"
curl -fsSL -o world.geojson https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_10m_admin_0_countries_ind.geojson
echo "3e67a5a6ddeff3247ca8400cd2514fd4a5ac6e5432823b25d610a7028597d45f  world.geojson" | sha256sum -c --quiet
# Vatican City is left out: at this scale it shrinks to nothing, and the globe can't draw an empty shape.
# The globe needs clockwise outlines (gj2008). With the other direction it fills everything outside a country.
# Simplified as one map, so neighbours still share the same border.
npx --yes mapshaper@0.6 world.geojson -filter 'ISO_A2_EH != "-99" && ISO_A2_EH != "VA"' -each 'iso = ISO_A2_EH, name = NAME' \
  -sort POP_EST descending -dissolve iso copy-fields=name -simplify weighted 1.4% keep-shapes \
  -filter-islands min-area=300km2 -clean -o "$out" format=geojson gj2008 precision=0.01
