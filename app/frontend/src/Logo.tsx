// Logo CyberSOC AI : un bouclier (sécurité) qui contient un petit réseau de neurones (IA)
export default function Logo({ size = 32 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <path d="M32 4 55 12v18c0 14.5-9.3 25-23 30C18.300 55 9 44.500 9 30V12Z"
            fill="#6a3fd4" stroke="#4a86f0" strokeWidth="4" strokeLinejoin="round" />
      <path d="M21 23 32 32M21 41 32 32M32 32 44 23M32 32 44 41M21 23V41"
            stroke="#ffb3d9" strokeWidth="3" strokeLinecap="round" fill="none" />
      <g fill="#ffffff">
        <circle cx="21" cy="23" r="4.500" />
        <circle cx="21" cy="41" r="4.500" />
        <circle cx="44" cy="23" r="4.500" />
        <circle cx="44" cy="41" r="4.500" />
      </g>
      <circle cx="32" cy="32" r="6.500" fill="#ff7dbd" stroke="#6a3fd4" strokeWidth="2" />
    </svg>
  );
}
