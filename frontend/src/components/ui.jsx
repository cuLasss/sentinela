import { SEVERITY, ROLE, STAGE_LABEL, mitreUrl } from '../lib/format.js';

/* Icones de traco (24x24), desenhados para esta interface. Decorativos por
 * padrao (aria-hidden); quem precisa de nome acessivel usa `label`. */
const PATHS = {
  shield: 'M12 3 4.5 6v5.5c0 4.6 3.1 8.4 7.5 9.5 4.4-1.1 7.5-4.9 7.5-9.5V6L12 3Z',
  shieldCheck: 'M12 3 4.5 6v5.5c0 4.6 3.1 8.4 7.5 9.5 4.4-1.1 7.5-4.9 7.5-9.5V6L12 3Z M8.8 12.2l2.2 2.2 4.4-4.6',
  alert: 'M12 4 2.8 19.5h18.4L12 4Z M12 10v4.2 M12 16.9v.2',
  eye: 'M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12Z M12 14.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6Z',
  check: 'M5 12.5 10 17.5 19.5 7',
  x: 'M6 6l12 12 M18 6 6 18',
  play: 'M8 5.5v13l10.5-6.5L8 5.5Z',
  upload: 'M12 15.5V4 M7.5 8.5 12 4l4.5 4.5 M4.5 15v3.5A1.5 1.5 0 0 0 6 20h12a1.5 1.5 0 0 0 1.5-1.5V15',
  download: 'M12 4v11.5 M7.5 11 12 15.5 16.5 11 M4.5 15v3.5A1.5 1.5 0 0 0 6 20h12a1.5 1.5 0 0 0 1.5-1.5V15',
  file: 'M14 3.5H7A1.5 1.5 0 0 0 5.5 5v14A1.5 1.5 0 0 0 7 20.5h10a1.5 1.5 0 0 0 1.5-1.5V8L14 3.5Z M14 3.5V8h4.5 M8.5 12.5h7 M8.5 16h7',
  chevron: 'M9 6l6 6-6 6',
  key: 'M14.5 4.5a5 5 0 1 0 2.9 9.1L20 16.2V19h-2.8v-2h-2v-2l-1.3-1.3A5 5 0 0 0 14.5 4.5Z M15.5 8.5h.01',
  spark: 'M12 3.5l1.8 5 5 1.8-5 1.8-1.8 5-1.8-5-5-1.8 5-1.8 1.8-5Z M19 15.5l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8.8-2Z',
  sun: 'M12 16.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9Z M12 2.5v2 M12 19.5v2 M4.2 4.2l1.4 1.4 M18.4 18.4l1.4 1.4 M2.5 12h2 M19.5 12h2 M4.2 19.8l1.4-1.4 M18.4 5.6l1.4-1.4',
  moon: 'M20 14.2A8 8 0 0 1 9.8 4a8 8 0 1 0 10.2 10.2Z',
  external: 'M14 4.5h5.5V10 M19.5 4.5 11 13 M17 13.5v5A1.5 1.5 0 0 1 15.5 20h-10A1.5 1.5 0 0 1 4 18.5v-10A1.5 1.5 0 0 1 5.5 7h5',
  printer: 'M7 8.5V4h10v4.5 M7 16.5H5.5A1.5 1.5 0 0 1 4 15v-5a1.5 1.5 0 0 1 1.5-1.5h13A1.5 1.5 0 0 1 20 10v5a1.5 1.5 0 0 1-1.5 1.5H17 M7 13.5h10V20H7v-6.5Z',
  copy: 'M9 9h10.5v10.5H9V9Z M15 9V4.5H4.5V15H9',
  clock: 'M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Z M12 7.5V12l3 2',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z M4.5 20a7.5 7.5 0 0 1 15 0',
  globe: 'M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Z M3.5 12h17 M12 3.5c2.3 2.4 3.4 5.2 3.4 8.5s-1.1 6.1-3.4 8.5c-2.3-2.4-3.4-5.2-3.4-8.5S9.7 5.9 12 3.5Z',
  terminal: 'M4 5.5h16v13H4v-13Z M7.5 9.5 10.5 12l-3 2.5 M12.5 15h4',
  list: 'M9 6.5h11 M9 12h11 M9 17.5h11 M4.5 6.5h.01 M4.5 12h.01 M4.5 17.5h.01',
  book: 'M5 4.5h5.5A2.5 2.5 0 0 1 13 7v13a2 2 0 0 0-2-2H5V4.5Z M19 4.5h-3.5A2.5 2.5 0 0 0 13 7v13a2 2 0 0 1 2-2h4V4.5Z',
  message: 'M20 12a7.5 7.5 0 0 1-11.1 6.6L4 20l1.4-4.6A7.5 7.5 0 1 1 20 12Z',
  lock: 'M6.5 10.5h11v9h-11v-9Z M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5',
  server: 'M4.5 4.5h15v6h-15v-6Z M4.5 13.5h15v6h-15v-6Z M8 7.5h.01 M8 16.5h.01',
  layers: 'M12 3.5 3.5 8 12 12.5 20.5 8 12 3.5Z M3.5 12 12 16.5 20.5 12 M3.5 16 12 20.5 20.5 16',
  bolt: 'M13 3 5 13.5h6L10 21l8-10.5h-6L13 3Z',
  info: 'M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Z M12 11v5.5 M12 7.8v.2',
  back: 'M10 6l-6 6 6 6 M4 12h16',
  target: 'M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Z M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z M12 12h.01',
  plus: 'M12 5v14 M5 12h14',
  send: 'M4 12 20 4l-6 16-2.5-6.5L4 12Z M11.5 13.5 20 4',
};

export function Icon({ name, label, size, className, strokeWidth = 1.8 }) {
  const d = PATHS[name];
  if (!d) return null;
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} className={className} fill="none" stroke="currentColor" strokeWidth={strokeWidth} strokeLinecap="round" strokeLinejoin="round" aria-hidden={label ? undefined : true} role={label ? 'img' : undefined} aria-label={label}>
      <path d={d} />
    </svg>
  );
}

/** A marca: escudo, olho e o circuito — a mesma ideia do logotipo, em vetor. */
export function Mark({ size = 34 }) {
  return (
    <svg viewBox="0 0 64 64" width={size} height={size} aria-hidden="true">
      <path d="M32 4 10 13v15c0 15 9.4 27.2 22 31 12.6-3.8 22-16 22-31V13L32 4Z" fill="none" stroke="#84ff30" strokeWidth="4.5" strokeLinejoin="round" />
      <path d="M15 32c4.6-7 10.4-10.5 17-10.5S44.4 25 49 32c-4.6 7-10.4 10.5-17 10.5S19.6 39 15 32Z" fill="none" stroke="currentColor" strokeWidth="3" strokeLinejoin="round" opacity="0.92" />
      <circle cx="32" cy="32" r="6.2" fill="#84ff30" />
      <path d="M3 32h23" stroke="#84ff30" strokeWidth="3.4" strokeLinecap="round" />
      <circle cx="4.5" cy="32" r="3.2" fill="#84ff30" />
    </svg>
  );
}

export function Brand({ onClick }) {
  return (
    <button type="button" className="brand" onClick={onClick} aria-label="Sentinela — página inicial">
      <Mark />
      <span className="brand-word">SENTINELA</span>
    </button>
  );
}

export function Sev({ value, large }) {
  if (!value) return null;
  return (
    <span className={`chip sev-${value}${large ? ' chip-lg' : ''}`}>
      <span className="dot" aria-hidden="true" />
      {SEVERITY[value] ?? value}
    </span>
  );
}

export function Role({ value }) {
  if (!value) return null;
  return (
    <span className={`chip role-${value}`}>
      <span className="dot" aria-hidden="true" />
      {ROLE[value] ?? value}
    </span>
  );
}

export function Stage({ value }) {
  if (!value) return null;
  return <span className="tag">{STAGE_LABEL[value] ?? value}</span>;
}

export function Mitre({ id }) {
  const url = mitreUrl(id);
  return (
    <a className="tag" href={url} target="_blank" rel="noopener noreferrer" title={`Técnica ${id} na base MITRE`}>
      {id}
    </a>
  );
}

/** Citacao de evidencia: abre a linha crua do arquivo, com vizinhanca. */
export function Ev({ id, onOpen }) {
  if (!id) return null;
  return (
    <button type="button" className="ev" onClick={() => onOpen?.(id)} title="Abrir a linha original do log">
      {id}
    </button>
  );
}

export function EvList({ ids, onOpen, max = 6 }) {
  const list = [...new Set(ids ?? [])];
  if (!list.length) return null;
  return (
    <span className="row" style={{ gap: 4 }}>
      {list.slice(0, max).map((id) => (
        <Ev key={id} id={id} onOpen={onOpen} />
      ))}
      {list.length > max && <span className="muted small">+{list.length - max}</span>}
    </span>
  );
}

export function Empty({ icon = 'shieldCheck', title, children }) {
  return (
    <div className="empty">
      <Icon name={icon} />
      <strong style={{ color: 'var(--text)' }}>{title}</strong>
      {children && <div className="small" style={{ maxWidth: '52ch' }}>{children}</div>}
    </div>
  );
}

export function Spinner({ label = 'Carregando' }) {
  return <span className="spinner" role="status" aria-label={label} />;
}
