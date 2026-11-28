import { useEffect, useRef, useState } from 'react';

const mq = () => (typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null);

/** Quem pediu menos movimento ao sistema recebe a pagina parada (e completa). */
export function useReducedMotion() {
  const [reduce, setReduce] = useState(() => Boolean(mq()?.matches));
  useEffect(() => {
    const m = mq();
    if (!m) return undefined;
    const on = () => setReduce(m.matches);
    m.addEventListener?.('change', on);
    return () => m.removeEventListener?.('change', on);
  }, []);
  return reduce;
}

/** Entrou na tela? (uma vez, para revelar; ou sempre, para pausar o que nao se ve) */
export function useInView({ once = true, threshold = 0.2, rootMargin = '0px' } = {}) {
  const ref = useRef(null);
  const [inView, setInView] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    if (!('IntersectionObserver' in window)) {
      setInView(true);
      return undefined;
    }
    const io = new IntersectionObserver(
      ([e]) => {
        if (e.isIntersecting) {
          setInView(true);
          if (once) io.disconnect();
        } else if (!once) setInView(false);
      },
      { threshold, rootMargin },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [once, threshold, rootMargin]);
  return [ref, inView];
}

/** Conta de 0 ate `to` quando `run` liga (desacelerando no fim). */
export function useCountUp(to, { run = true, ms = 1600 } = {}) {
  const reduce = useReducedMotion();
  const [v, setV] = useState(0);
  useEffect(() => {
    if (!run) return undefined;
    if (reduce) {
      setV(to);
      return undefined;
    }
    let raf = 0;
    const t0 = performance.now();
    const step = (t) => {
      const p = Math.min(1, (t - t0) / ms);
      setV(to * (1 - (1 - p) ** 3));
      if (p < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [to, run, ms, reduce]);
  return v;
}

/** Quanto do elemento (alto) ja passou pela tela: 0 no topo, 1 no fim. */
export function useScrollProgress(ref, { enabled = true } = {}) {
  const [p, setP] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el || !enabled) return undefined;
    let raf = 0;
    const measure = () => {
      raf = 0;
      const r = el.getBoundingClientRect();
      const total = r.height - window.innerHeight;
      const x = total > 0 ? Math.min(1, Math.max(0, -r.top / total)) : 0;
      // quantizado: rolar um pixel nao redesenha a secao inteira
      setP(Math.round(x * 500) / 500);
    };
    const on = () => {
      if (!raf) raf = requestAnimationFrame(measure);
    };
    measure();
    window.addEventListener('scroll', on, { passive: true });
    window.addEventListener('resize', on);
    return () => {
      window.removeEventListener('scroll', on);
      window.removeEventListener('resize', on);
      cancelAnimationFrame(raf);
    };
  }, [ref, enabled]);
  return p;
}

/** Leva a uma secao sem mexer no endereco (o # e das rotas). */
export function scrollToId(id) {
  const el = document.getElementById(id);
  if (!el) return;
  const reduce = Boolean(mq()?.matches);
  el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  // o foco acompanha (teclado e leitor de tela chegam onde a tela chegou)
  el.setAttribute('tabindex', '-1');
  el.focus({ preventScroll: true });
}
