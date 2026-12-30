export type KGNode = { id: string; label: string; props?: Record<string, string> };
export type KGEdge = { from: string; to: string; rel?: string };
export type KGData = { nodes: KGNode[]; edges: KGEdge[] };

export const COLORS: Record<string, string> = {
  Alert: "#e5534b", Technique: "#a878f0", Host: "#4a90e2",
  User: "#3fb96f", IP: "#ee9336", CVE: "#d9c14a",
  Rule: "#1fa3b5", Mitigation: "#8fc46b", Group: "#e57fb3", Software: "#b98a62",
};
// Type inconnu : même gris dans la légende et dans le graphe
export const DEFAULT_COLOR = "#8fa0b3";

type Props = {
  kg: KGData;
  selected?: string | null;
  onSelect?: (id: string) => void;
};

const short = (id: string) => (id.length > 16 ? `${id.slice(0, 8)}…` : id);

export default function Graph({ kg, selected, onSelect }: Props) {
  if (kg.nodes.length === 0) return <p className="muted">Pas de graphe pour cette alerte.</p>;

  const W = 800, H = 560, cx = W / 2, cy = H / 2, r = 205;
  const crowded = kg.nodes.length > 14;
  const nodeR = crowded ? 11 : 16;

  // L'alerte est placée au centre (s'il n'y en a qu'une), les autres nœuds en cercle, groupés par type
  const alerts = kg.nodes.filter(n => n.label === "Alert");
  const center = alerts.length === 1 && kg.nodes.length > 2 ? alerts[0] : null;
  const ring = kg.nodes
    .filter(n => n !== center)
    .sort((a, b) => a.label.localeCompare(b.label));

  const pos: Record<string, { x: number; y: number; angle: number | null }> = {};
  if (center) pos[center.id] = { x: cx, y: cy, angle: null };
  ring.forEach((n, i) => {
    const a = (2 * Math.PI * i) / ring.length - Math.PI / 2;
    pos[n.id] = { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a), angle: a };
  });

  return (
    <svg className="graph" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Graphe de connaissances">
      {kg.edges.map((e, i) => {
        const p = pos[e.from], q = pos[e.to];
        if (!p || !q) return null;
        const active = selected === e.from || selected === e.to;
        // Graphe chargé : les relations se lisent dans le panneau de détails, pas sur les arêtes
        const showRel = e.rel && !crowded;
        return (
          <g key={i}>
            <line x1={p.x} y1={p.y} x2={q.x} y2={q.y}
                  className={active ? "edge active" : "edge"} />
            {showRel && (
              <text x={p.x + (q.x - p.x) * 0.5} y={p.y + (q.y - p.y) * 0.5 - 4}
                    fontSize={11} className="rel" textAnchor="middle">
                {e.rel}
              </text>
            )}
          </g>
        );
      })}

      {kg.nodes.map(n => {
        const p = pos[n.id];
        const cos = p.angle === null ? 0 : Math.cos(p.angle);
        const sin = p.angle === null ? 1 : Math.sin(p.angle);
        const anchor = cos > 0.15 ? "start" : cos < -0.15 ? "end" : "middle";
        const gap = nodeR + 8;
        return (
          <g key={n.id} style={{ cursor: onSelect ? "pointer" : "default" }} onClick={() => onSelect?.(n.id)}>
            <title>{`${n.id} (${n.label})`}</title>
            <circle cx={p.x} cy={p.y} r={n === center ? 20 : nodeR}
                    fill={COLORS[n.label] ?? DEFAULT_COLOR}
                    className={selected === n.id ? "node selected" : "node"} />
            <text x={p.x + cos * gap} y={p.y + sin * (n === center ? 36 : gap + 4) + 4}
                  textAnchor={anchor} fontSize={12}>
              {short(n.id)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
