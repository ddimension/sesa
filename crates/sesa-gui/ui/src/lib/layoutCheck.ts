// Layout assertions for the screenshot harness (only loaded with `?mock&check`). Writes the
// result as JSON into `document.body.dataset.sesaCheck`; scripts/gui-screenshots.sh reads it
// from `chrome --dump-dom`.
export interface CheckResult {
  ok: boolean;
  problems: string[];
}

export function runLayoutCheck(view: 'approval' | 'dashboard'): CheckResult {
  const problems: string[] = [];
  const de = document.documentElement;
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  if (de.scrollWidth > vw) problems.push(`page scrollWidth ${de.scrollWidth} > viewport ${vw}`);
  if (de.scrollHeight > vh) problems.push(`page scrollHeight ${de.scrollHeight} > viewport ${vh}`);
  if (document.body.scrollWidth > vw) problems.push(`body scrollWidth ${document.body.scrollWidth} > viewport ${vw}`);
  if (document.body.scrollHeight > vh) problems.push(`body scrollHeight ${document.body.scrollHeight} > viewport ${vh}`);
  const inside = (el: Element, name: string) => {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.left < 0 || r.top < 0 || r.right > vw + 0.5 || r.bottom > vh + 0.5) {
      problems.push(`${name} outside viewport (${Math.round(r.left)},${Math.round(r.top)} ${Math.round(r.right)},${Math.round(r.bottom)}) in ${vw}x${vh}`);
    }
  };
  if (view === 'approval') {
    const buttons = [...document.querySelectorAll('footer .btns button')];
    if (buttons.length < 2) problems.push('approve/deny buttons not found');
    buttons.forEach((b) => inside(b, `button "${b.textContent?.trim()}"`));
    // every footer control must be visible too
    document.querySelectorAll('footer select, footer input').forEach((el) => inside(el, `footer control #${el.id}`));
    // result dialog of a Send
    const modal = document.querySelector('.modal');
    if (modal) {
      inside(modal, 'modal');
      if (modal.scrollWidth > modal.clientWidth) problems.push(`modal scrollWidth ${modal.scrollWidth} > clientWidth ${modal.clientWidth}`);
      document.querySelectorAll('.modal .actions button').forEach((b) => inside(b, `modal button "${b.textContent?.trim()}"`));
    }
  } else {
    const modal = document.querySelector('.modal');
    if (modal) {
      inside(modal, 'modal');
      if (modal.scrollWidth > modal.clientWidth) problems.push(`modal scrollWidth ${modal.scrollWidth} > clientWidth ${modal.clientWidth}`);
      document.querySelectorAll('.modal .actions button').forEach((b) => inside(b, `modal button "${b.textContent?.trim()}"`));
    }
    // nothing in the main content may be wider than the window
    document.querySelectorAll('main > .page, nav, .savebar, .savebar button').forEach((el) => inside(el, el.tagName.toLowerCase() + (el.className ? '.' + el.className : '')));
  }
  return { ok: problems.length === 0, problems };
}
