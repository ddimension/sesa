import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

const theme = new URLSearchParams(location.search).get('theme');
if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;

// Screenshot harness (mock mode only): `colwidths=<table key>:<w1>,<w2>,...` stores column widths before the tables render.
{
  const qq = new URLSearchParams(location.search);
  const cw = qq.has('mock') ? qq.get('colwidths') : null;
  if (cw) {
    const [k, list] = cw.split(':');
    const w = list.split(',').map(Number);
    try {
      localStorage.setItem('sesa.colwidths.' + k, JSON.stringify({ [String(w.length)]: w }));
    } catch {
      /* ignore */
    }
  }
}

mount(App, { target: document.getElementById('app')! });

// Layout check for the screenshot harness (mock mode only).
const q = new URLSearchParams(location.search);
if (q.has('mock') && q.has('check')) {
  setTimeout(async () => {
    const { runLayoutCheck } = await import('./lib/layoutCheck');
    const view = window.__SESA_VIEW__ ?? (q.get('view') === 'approval' ? 'approval' : 'dashboard');
    document.body.dataset.sesaCheck = JSON.stringify(runLayoutCheck(view));
  }, 1800);
}
