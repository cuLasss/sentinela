export default function Sparkline({ data = [], color = 'currentColor' }) {
  if (data.length < 2) return <svg className="spark" viewBox="0 0 100 20" preserveAspectRatio="none" />;

  const max = Math.max(...data);
  const min = Math.min(...data);
  const span = max - min;
  const step = 100 / (data.length - 1);

  // série constante desenha no meio; colada no chão parecia borda, não gráfico
  const y = (v) => (span === 0 ? 10 : 18 - ((v - min) / span) * 16);
  const pts = data.map((v, i) => `${(i * step).toFixed(2)},${y(v).toFixed(2)}`);

  return (
    <svg className="spark" viewBox="0 0 100 20" preserveAspectRatio="none" aria-hidden="true">
      <polygon points={`0,20 ${pts.join(' ')} 100,20`} fill={color} opacity="0.11" />
      <polyline
        points={pts.join(' ')}
        fill="none"
        stroke={color}
        strokeWidth="1.2"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
