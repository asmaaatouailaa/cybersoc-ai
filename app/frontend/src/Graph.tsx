export type KGNode = { id: string; label: string; props?: Record<string, string> };
export type KGEdge = { from: string; to: string; rel?: string };
export type KGData = { nodes: KGNode[]; edges: KGEdge[] };

export const COLORS: Record<string, string> = {
  Alert: "#C0392B", Technique: "#8E44AD", Host: "#2E6FBF",
  User: "#27AE60", IP: "#E67E22", CVE: "#7F8C8D",
};

type Props = {
  kg: KGData;
  selected?: string | null;
  onSelect?: (id: string) => void;
};

export default function Graph({ kg, selected, onSelect }: Props) {
  if (kg.nodes.length === 0) return <p>Pas de graphe pour cette alerte.</p>;

  const W = 640, H = 400, cx = W / 2, cy = H / 2, r = 150;
  const pos: Record<string, { x: number; y: number }> = {};
  kg.nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / kg.nodes.length;
    pos[n.id] = { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a) };
  });

  return (
    <svg width={W} height={H} style={{ border: "1px solid #888", borderRadius: 8 }}>
      {/* Arêtes et noms des relations (au milieu de l'arête) */}
      {kg.edges.map((e, i) =>
        pos[e.from] && pos[e.to] && (
          <g key={i}>
            <line
              x1={pos[e.from].x} y1={pos[e.from].y}
              x2={pos[e.to].x} y2={pos[e.to].y}
              stroke="#888"
            />
            {e.rel && (
              <text
                x={pos[e.from].x + (pos[e.to].x - pos[e.from].x) * 0.5}
                y={pos[e.from].y + (pos[e.to].y - pos[e.from].y) * 0.5 - 4}
                fontSize={9}
                fill="#aaa"
                textAnchor="middle"
                stroke="#14161b"
                strokeWidth={3}
                paintOrder="stroke"
              >
                {e.rel}
              </text>
            )}
          </g>
        )
      )}

      {/* Nœuds cliquables */}
      {kg.nodes.map(n => (
        <g
          key={n.id}
          style={{ cursor: onSelect ? "pointer" : "default" }}
          onClick={() => onSelect?.(n.id)}
        >
          <circle
            cx={pos[n.id].x} cy={pos[n.id].y} r={16}
            fill={COLORS[n.label] ?? "#2E6FBF"}
            stroke={selected === n.id ? "#fff" : "none"}
            strokeWidth={3}
          />
          <text
            x={pos[n.id].x} y={pos[n.id].y + 32}
            textAnchor="middle" fontSize={11} fill="currentColor"
            stroke="#14161b" strokeWidth={3} paintOrder="stroke"
          >
            {n.id}
          </text>
        </g>
      ))}
    </svg>
  );
}