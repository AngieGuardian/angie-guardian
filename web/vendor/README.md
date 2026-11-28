# Vendored third-party assets

These files are committed into the repository. Dashboard dependencies are
embedded into `guardiand`; the Argon2id worker, runtime and WASM are instead
shipped separately in release archives and served same-origin by Angie from
`/usr/share/guardian/assets`. The daemon deliberately does not serve them, so
public browser asset traffic cannot consume its request capacity. Nothing here
is fetched from the network at build or run time.

## chart.umd.min.js

- **Library:** Chart.js
- **Version:** 4.6.2
- **Build:** UMD, minified (`dist/chart.umd.min.js`). The full UMD build
  auto-registers all controllers, scales, and elements, so the dashboard uses the
  global `window.Chart` directly with no `Chart.register(...)` calls.
- **License:** MIT (c) Chart.js Contributors
- **Upstream:** https://www.chartjs.org — source of the exact file is the npm
  registry tarball `https://registry.npmjs.org/chart.js/-/chart.js-4.6.2.tgz`,
  path `package/dist/chart.umd.min.js`.
- **Local edit:** the trailing `//# sourceMappingURL=chart.umd.min.js.map` comment
  was removed so the browser never requests a `.map` we do not serve. No other
  change.
- **SHA-256 (of the committed file, post-edit):**
  `2c8bf8979f811bda58120aa42780f8539a45e63b5c2dcf826c735e9e41f713a5`

Verify the committed blob at any time with:

```sh
sha256sum web/vendor/chart.umd.min.js
```

This recorded hash is our integrity anchor (a same-origin embedded asset cannot use
Subresource Integrity), letting a reviewer confirm the blob was not tampered.

## chart-geo.umd.min.js

- **Library:** chartjs-chart-geo (Chart.js module for charting maps)
- **Version:** 4.3.6
- **Build:** UMD, minified (`build/index.umd.min.js`), renamed for clarity. The
  bundle is self-contained: d3-geo, d3-array, d3-color, d3-interpolate,
  d3-scale-chromatic and topojson-client are all rolled in, and it re-exports
  topojson as `ChartGeo.topojson`, so no second library is needed to turn the
  atlas below into GeoJSON features.
- **License:** MIT (c) Samuel Gratzl
- **Upstream:** https://www.sgratzl.com/chartjs-chart-geo/ — source of the exact
  file is the npm registry tarball
  `https://registry.npmjs.org/chartjs-chart-geo/-/chartjs-chart-geo-4.3.6.tgz`,
  path `package/build/index.umd.min.js`.
- **Local edit:** the trailing `//# sourceMappingURL=index.umd.min.js.map`
  comment was removed so the browser never requests a `.map` we do not serve.
  No other change.
- **SHA-256 (of the committed file, post-edit):**
  `b97d16a78122c6851e488d1e680479bfa4472b0f3beec21a992df09d97d3080e`

It declares a peer dependency on `chart.js ^4.1.0` (satisfied by the 4.6.2
above) and reads the `Chart` global at load time, so its `<script>` tag **must**
come after `chart.umd.min.js`. Like the full Chart.js UMD build, it
self-registers its controllers, scales and elements, so the dashboard needs no
`Chart.register(...)` call.

## chartjs-plugin-zoom.min.js

- **Library:** chartjs-plugin-zoom (wheel/pinch zoom and pointer pan for Chart.js)
- **Version:** 3.0.2
- **Build:** Minified UMD (`dist/chartjs-plugin-zoom.min.js`).
- **License:** MIT (c) 2013-present chartjs-plugin-zoom contributors
- **Upstream:** https://www.chartjs.org/chartjs-plugin-zoom/ — source of the
  exact file is the npm registry tarball
  `https://registry.npmjs.org/chartjs-plugin-zoom/-/chartjs-plugin-zoom-3.0.2.tgz`,
  path `package/dist/chartjs-plugin-zoom.min.js`.
- **Local edit:** no change (the published minified file has no source-map
  reference).
- **SHA-256 (of the committed file):**
  `2c5f06cd6d790f7c2a61ecb16ed1c433be7e7898ce8c74ed784e0e2dc7de6489`

The UMD bundle reads the `Chart` global, so it must load after Chart.js.
Its standard pan/zoom handlers expect Cartesian min/max scales. The dashboard
supplies projection-specific handlers for the chartjs-chart-geo map.

## countries-110m.json

- **Data:** world-atlas — TopoJSON world map, 1:110m resolution
  (`countries` + `land` objects, 177 country geometries).
- **Version:** 2.0.2
- **License:** ISC (c) Michael Bostock. Derived from
  [Natural Earth](https://www.naturalearthdata.com), which is public domain.
- **Upstream:** npm registry tarball
  `https://registry.npmjs.org/world-atlas/-/world-atlas-2.0.2.tgz`, path
  `package/countries-110m.json`.
- **Local edit:** none.
- **SHA-256 (of the committed file):**
  `2516c915867c7baf18ddec727aec46c315541a07cfb3d79a6559b05d5e94eee8`

chartjs-chart-geo ships no map data, so the geometry has to come from
somewhere; this is that somewhere. The 110m resolution is deliberate: the 50m
and 10m variants are 739 KB and 3.5 MB for detail a dashboard-sized choropleth
cannot show. Country geometries are keyed by **ISO 3166-1 numeric** id, which
is why the dashboard carries an alpha-2 → numeric table (GeoIP returns
alpha-2). Note the atlas has fewer countries than GeoIP can report; the
dashboard lists the remainder beside the map rather than dropping them.

## Updating

1. Download the desired version's tarball from the npm registry
   (e.g. `https://registry.npmjs.org/chart.js/-/chart.js-<version>.tgz`).
2. Extract the vendored path to `web/vendor/`:
   - chart.js: `package/dist/chart.umd.min.js` → `chart.umd.min.js`
   - chartjs-chart-geo: `package/build/index.umd.min.js` → `chart-geo.umd.min.js`
   - chartjs-plugin-zoom: `package/dist/chartjs-plugin-zoom.min.js` →
     `chartjs-plugin-zoom.min.js`
   - world-atlas: `package/countries-110m.json` → `countries-110m.json`
3. Remove the trailing `sourceMappingURL` comment from the JavaScript files.
4. Update the version and SHA-256 above.
5. Rebuild and run the dashboard; confirm charts and the map render and the
   browser makes no external request (see the dashboard-charts test notes / e2e).
