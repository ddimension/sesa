import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

const theme = new URLSearchParams(location.search).get('theme');
if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;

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
