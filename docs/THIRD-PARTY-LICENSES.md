# Third-party notices

## World map illustration

`apps/web/public/world-map.svg` is a static vector map generated for this project from the `basemap-data` 2.0.0 geographic datasets. The package metadata identifies its coastline, lake, river, land-sea mask and political-boundary datasets as derived from GSHHG 2.3.6 and distributed under GNU LGPL-3.0-or-later. The map is a visual reference only; the clickable markers use explicitly configured approximate country centroids and do not represent individual people or precise asset locations.

The corresponding license texts are included in `docs/licenses/`:

- `basemap-data-LGPL-3.0-or-later.txt`
- `basemap-data-GPL-3.0.txt`
- `basemap-data-MIT.txt`
- `basemap-MIT.txt`

The Basemap plotting library used to render the asset is MIT-licensed. The geographic dataset notice is retained here so the asset's provenance remains clear.

Source project and data notice: https://pypi.org/project/basemap-data/

## Motion and icons

- Motion for React: https://motion.dev/ — see the library's own license and version pinned in `apps/web/package.json`.
- Lucide React: https://lucide.dev/ — ISC-licensed icon set; version pinned in `apps/web/package.json`.
