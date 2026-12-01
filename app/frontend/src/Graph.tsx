import type { KG } from "./api";

export default function Graph({ kg }: { kg: KG }) {
  if (kg.nodes.length === 0) return <p>Pas de graphe pour cette alerte.</p>;
  const W = 420, H = 240, cx = W / 2, cy = H / 2, r = 85;
  const pos: Record<string, { x: number; y: number }> = {};
  kg.nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / kg.nodes.length;
    pos[n.id] = { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a) };
  });
  return (
    <svg width={W} height={H} style={{ border: "1px solid #888", borderRadius: 8 }}>
      {kg.edges.map((e, i) => pos[e.from] && pos[e.to] && (
        <line key={i} x1={pos[e.from].x} y1={pos[e.from].y} x2={pos[e.to].x} y2={pos[e.to].y} stroke="#888" />
      ))}
      {kg.nodes.map(n => (
        <g key={n.id}>
          <circle cx={pos[n.id].x} cy={pos[n.id].y} r={16} fill="#2E6FBF" />
          <text x={pos[n.id].x} y={pos[n.id].y + 32} textAnchor="middle" fontSize={11} fill="currentColor">
            {n.id} ({n.label})
          </text>
        </g>
      ))}
    </svg>
  );
}