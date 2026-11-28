const logoSrc = `${import.meta.env.BASE_URL}sentinela-logo.png`;

/** Identidade visual unica para home, conexao e barras laterais. */
export default function Brand({ variant = 'rail', tagline }) {
  return (
    <div className={`sentinela-brand sentinela-brand--${variant}`}>
      <img src={logoSrc} alt="Sentinela" />
      {tagline && <span>{tagline}</span>}
    </div>
  );
}
