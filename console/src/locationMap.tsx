// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** A map of reported positions without map tiles (docs/contracts/v1.md §42.4): devices or one
 * device's path, their accuracy and the location sites, drawn to scale. */
import { useMemo, useState } from "react";
import { Maximize, ZoomIn, ZoomOut } from "lucide-react";
import { fit, groupSpots, metresPerUnit, project, scaleBar, zoom, type Spot, type View } from "./geo";
import { fmtNumber, t } from "./i18n";

/** The drawing's own size; it scales to the page. */
const SIZE = 480;
/** Names listed for a group of points before "and N more". */
const NAMES = 5;

export function distanceText(m: number): string {
  return m >= 1000 ? `${fmtNumber(m / 1000)} km` : `${fmtNumber(m)} m`; // i18n-ignore
}

/** The words for points drawn as one. */
export function groupLabel(labels: string[]): string {
  if (labels.length <= NAMES) return labels.join("\n");
  const rest = labels.length - NAMES;
  return [...labels.slice(0, NAMES), t("and {n} more", { n: rest })].join("\n");
}

/** `spots` newest first. With `path`, they are one device's and joined in the order of time. */
export function LocationMap({ spots, sites = [], path = false, label }: { spots: Spot[]; sites?: Spot[]; path?: boolean; label: string }) {
  const [view, setView] = useState<View | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const near = spots[0]?.lon ?? sites[0]?.lon ?? 0;
  const at = useMemo(() => spots.map((s) => ({ ...s, ...project(s.lat, s.lon, near) })), [spots, near]);
  const places = useMemo(() => sites.map((s) => ({ ...s, ...project(s.lat, s.lon, near) })), [sites, near]);
  const all = useMemo(() => fit(at), [at]);
  if (!at.length) return null;

  const v = view ?? all;
  const px = (x: number) => ((x - v.x) / v.side + 0.5) * SIZE;
  const py = (y: number) => ((y - v.y) / v.side + 0.5) * SIZE;
  const inside = (x: number, y: number) => x > -20 && x < SIZE + 20 && y > -20 && y < SIZE + 20;
  const drawn = at.map((s) => ({ ...s, px: px(s.x), py: py(s.y), r: ((s.accuracyM ?? 0) / metresPerUnit(s.y) / v.side) * SIZE }));
  const groups = groupSpots(drawn, 16).filter((g) => inside(g[0]!.px, g[0]!.py));
  const bar = scaleBar(v, SIZE);
  const chosen = groups.find((g) => g.some((s) => s.key === selected));
  const pick = (g: (typeof groups)[number]) => {
    const s = g[0]!;
    setSelected(s.key);
    setView({ ...v, x: s.x, y: s.y });
  };

  return (
    <div className="location-map">
      <div className="buttons">
        <button onClick={() => setView(zoom(v, 0.5))}>
          <ZoomIn aria-hidden="true" />
          {t("Closer")}
        </button>
        <button onClick={() => setView(zoom(v, 2))}>
          <ZoomOut aria-hidden="true" />
          {t("Further away")}
        </button>
        <button
          onClick={() => {
            setView(null);
            setSelected(null);
          }}
        >
          <Maximize aria-hidden="true" />
          {t("Show all")}
        </button>
      </div>
      <svg viewBox={`0 0 ${SIZE} ${SIZE}`} role="group" aria-label={label}>
        {[1, 2, 3].map((i) => (
          <path key={i} className="map-grid" d={`M${(SIZE * i) / 4} 0V${SIZE}M0 ${(SIZE * i) / 4}H${SIZE}`} />
        ))}
        {places
          .filter((s) => inside(px(s.x), py(s.y)))
          .map((s) => (
            <g key={s.key} className="map-site" transform={`translate(${px(s.x)} ${py(s.y)})`}>
              <rect x={-6} y={-6} width={12} height={12} rx={2} />
              <text x={11} y={4}>
                {s.label}
              </text>
            </g>
          ))}
        {drawn
          .filter((s) => s.r > 8 && inside(s.px, s.py))
          .map((s) => (
            <circle key={s.key} className="map-accuracy" cx={s.px} cy={s.py} r={s.r} />
          ))}
        {path && <polyline className="map-path" points={drawn.map((s) => `${s.px},${s.py}`).join(" ")} />}
        {groups.map((g) => {
          const s = g[0]!;
          const words = groupLabel(g.map((x) => x.label));
          return (
            <g
              key={s.key}
              className={`map-spot${g === chosen ? " chosen" : ""}${path && g.some((x) => x.key === drawn[0]!.key) ? " latest" : ""}`}
              transform={`translate(${s.px} ${s.py})`}
              role="button"
              tabIndex={0}
              aria-label={words}
              onClick={() => pick(g)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") { // i18n-ignore
                  e.preventDefault();
                  pick(g);
                }
              }}
            >
              <title>{words}</title>
              <circle r={g.length > 1 ? 10 : 6} />
              {g.length > 1 && (
                <text textAnchor="middle" y={4}>
                  {g.length > 99 ? "99+" : g.length}
                </text>
              )}
            </g>
          );
        })}
        <g className="map-scale" transform={`translate(12 ${SIZE - 14})`}>
          <path d={`M0 -5V0H${bar.px}V-5`} />
          <text x={bar.px / 2} y={-8} textAnchor="middle">
            {distanceText(bar.metres)}
          </text>
        </g>
      </svg>
      {chosen && <p className="map-chosen">{groupLabel(chosen.map((s) => s.label))}</p>}
      <p className="hint">{t("Drawn to scale, north at the top, without streets: the console loads no maps from the internet. Circles show how exact a position is, squares are location sites.")}</p>
    </div>
  );
}
