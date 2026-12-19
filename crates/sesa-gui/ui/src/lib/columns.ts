// Resizable table columns and tooltips for truncated cells.
// Pure logic (clamp, storage format) first, DOM actions below. Used as `use:resizableColumns={'grants'}` on a <table>.

export const MIN_COL_WIDTH = 48;
export const MAX_COL_WIDTH = 2000;
export const KEY_STEP = 16;
const STORAGE_PREFIX = 'sesa.colwidths.';

/** Stored widths per column count: `{ "9": [120, 80, ...] }` (the unified view adds a column, so both layouts are remembered). */
export type WidthMap = Record<string, number[]>;

export function clampWidth(w: number): number {
  if (!Number.isFinite(w)) return MIN_COL_WIDTH;
  return Math.round(Math.min(MAX_COL_WIDTH, Math.max(MIN_COL_WIDTH, w)));
}

/** Parses the stored JSON; anything malformed yields an empty map, bad entries are dropped. */
export function parseStored(raw: string | null | undefined): WidthMap {
  if (!raw) return {};
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return {};
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return {};
  const out: WidthMap = {};
  for (const [k, arr] of Object.entries(v as Record<string, unknown>)) {
    const n = Number(k);
    if (!Number.isInteger(n) || n < 1 || n > 64 || !Array.isArray(arr) || arr.length !== n) continue;
    if (!arr.every((x) => typeof x === 'number' && Number.isFinite(x))) continue;
    out[k] = (arr as number[]).map(clampWidth);
  }
  return out;
}

export function serialize(map: WidthMap): string {
  return JSON.stringify(map);
}

/** Widths for a table with `count` columns, or null when none are stored for that count. */
export function widthsFor(map: WidthMap, count: number): number[] | null {
  const w = map[String(count)];
  return w && w.length === count ? w : null;
}

export function withWidths(map: WidthMap, count: number, widths: number[]): WidthMap {
  return { ...map, [String(count)]: widths.map(clampWidth) };
}

export function withoutWidths(map: WidthMap, count: number): WidthMap {
  const { [String(count)]: _drop, ...rest } = map;
  return rest;
}

export function sumWidths(widths: number[]): number {
  return widths.reduce((a, b) => a + b, 0);
}

/** Replaces one column width, clamped. */
export function setWidth(widths: number[], index: number, w: number): number[] {
  const next = widths.slice();
  next[index] = clampWidth(w);
  return next;
}

// ---- tooltips for truncated text ----

const ownTitles = new WeakSet<Element>();

function isSecret(el: Element): boolean {
  return !!el.closest('[data-secret]') || (el instanceof HTMLInputElement && el.type === 'password');
}

/** Sets `title` to the full text when the element is truncated, removes a title set earlier by this helper otherwise. A title written by the page is never touched. */
export function syncOverflowTitle(el: HTMLElement): boolean {
  const own = ownTitles.has(el);
  if (el.hasAttribute('title') && !own) return false;
  const truncated = !isSecret(el) && el.scrollWidth > el.clientWidth + 1;
  const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
  if (truncated && text) {
    if (el.getAttribute('title') !== text) el.setAttribute('title', text);
    ownTitles.add(el);
    return true;
  }
  if (own) {
    el.removeAttribute('title');
    ownTitles.delete(el);
  }
  return false;
}

/** Action: full text as tooltip only while the element is truncated (checked on resize and on content change). */
export function overflowTitle(node: HTMLElement) {
  const check = () => syncOverflowTitle(node);
  const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(check) : null;
  ro?.observe(node);
  const mo = typeof MutationObserver !== 'undefined' ? new MutationObserver(check) : null;
  mo?.observe(node, { childList: true, characterData: true, subtree: true });
  check();
  return {
    destroy() {
      ro?.disconnect();
      mo?.disconnect();
    },
  };
}

// ---- resizable columns ----

function load(key: string): WidthMap {
  try {
    return parseStored(localStorage.getItem(STORAGE_PREFIX + key));
  } catch {
    return {};
  }
}

function save(key: string, map: WidthMap) {
  try {
    if (Object.keys(map).length === 0) localStorage.removeItem(STORAGE_PREFIX + key);
    else localStorage.setItem(STORAGE_PREFIX + key, serialize(map));
  } catch {
    /* storage unavailable: widths just are not remembered */
  }
}

function headerCells(table: HTMLTableElement): HTMLTableCellElement[] {
  const row = table.tHead?.rows[0];
  return row ? Array.from(row.cells) : [];
}

function labelOf(th: HTMLElement): string {
  let s = '';
  th.childNodes.forEach((n) => {
    if (n.nodeType === Node.TEXT_NODE) s += n.textContent;
  });
  return s.trim() || (th.textContent ?? '').trim() || 'actions';
}

/** Action for a `<table>` with a `<thead>`: drag handles on the header cells, widths remembered under `sesa.colwidths.<key>`; also tooltips for truncated cells. */
export function resizableColumns(table: HTMLTableElement, param: string | { key: string }) {
  let key = typeof param === 'string' ? param : param.key;
  let map = load(key);
  let applied: number[] | null = null; // widths currently forced onto the table
  let count = 0;
  let busy = false;

  const cols = (): HTMLTableColElement[] => Array.from(table.querySelectorAll(':scope > colgroup > col'));

  function clearForced() {
    const ths = headerCells(table);
    const cs = cols();
    ths.forEach((th, i) => {
      th.style.removeProperty('width');
      cs[i]?.style.removeProperty('width');
    });
    table.style.removeProperty('width');
    table.style.removeProperty('min-width');
    table.style.removeProperty('table-layout');
    table.classList.remove('colresized');
    applied = null;
  }

  function force(widths: number[]) {
    const ths = headerCells(table);
    const cs = cols();
    ths.forEach((th, i) => {
      const px = `${widths[i]}px`;
      const col = cs.length === ths.length ? cs[i] : undefined;
      if (col) col.style.width = px;
      th.style.width = px;
    });
    table.classList.add('colresized');
    table.style.tableLayout = 'fixed';
    table.style.minWidth = '0';
    table.style.width = `${sumWidths(widths)}px`;
    applied = widths.slice();
  }

  function measure(): number[] {
    return headerCells(table).map((th) => clampWidth(th.getBoundingClientRect().width));
  }

  function persist() {
    if (applied) map = withWidths(map, count, applied);
    else map = withoutWidths(map, count);
    save(key, map);
  }

  function resizeTo(index: number, w: number) {
    const base = applied ?? measure();
    force(setWidth(base, index, w));
  }

  function resetColumn(index: number) {
    if (!applied) return;
    const before = applied.slice();
    clearForced();
    const natural = measure();
    before[index] = natural[index];
    // Keep other columns as the user set them; this one returns to its default width.
    force(before);
    persist();
  }

  function onHandleDown(e: PointerEvent, index: number, handle: HTMLElement) {
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const startW = (applied ?? measure())[index];
    handle.setPointerCapture(e.pointerId);
    handle.classList.add('active');
    const move = (ev: PointerEvent) => resizeTo(index, startW + ev.clientX - startX);
    const up = () => {
      handle.classList.remove('active');
      handle.removeEventListener('pointermove', move);
      handle.removeEventListener('pointerup', up);
      handle.removeEventListener('pointercancel', up);
      persist();
    };
    handle.addEventListener('pointermove', move);
    handle.addEventListener('pointerup', up);
    handle.addEventListener('pointercancel', up);
  }

  function buildHandles() {
    const ths = headerCells(table);
    ths.forEach((th, i) => {
      if (th.querySelector(':scope > .col-resizer')) return;
      const h = document.createElement('span');
      h.className = 'col-resizer';
      h.tabIndex = 0;
      h.setAttribute('role', 'separator');
      h.setAttribute('aria-orientation', 'vertical');
      h.setAttribute('aria-label', `Resize column ${labelOf(th)}`);
      h.addEventListener('pointerdown', (e) => onHandleDown(e, headerCells(table).indexOf(th), h));
      h.addEventListener('click', (e) => e.stopPropagation());
      h.addEventListener('dblclick', (e) => {
        e.stopPropagation();
        resetColumn(headerCells(table).indexOf(th));
      });
      h.addEventListener('keydown', (e) => {
        const idx = headerCells(table).indexOf(th);
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
          e.preventDefault();
          resizeTo(idx, (applied ?? measure())[idx] + (e.key === 'ArrowRight' ? KEY_STEP : -KEY_STEP));
          persist();
        } else if (e.key === 'Delete' || e.key === 'Backspace') {
          e.preventDefault();
          resetColumn(idx);
        }
      });
      th.appendChild(h);
      void i;
    });
  }

  /** (Re)reads the header set: new column count means other stored widths apply (or none). */
  function sync() {
    if (busy) return;
    busy = true;
    try {
      const n = headerCells(table).length;
      if (n === 0) return;
      buildHandles();
      if (n !== count) {
        if (applied) clearForced();
        count = n;
        const w = widthsFor(map, n);
        if (w) force(w);
      } else if (applied) {
        // Svelte may have rewritten the inline style or colgroup: put our widths back.
        const missing = table.style.width !== `${sumWidths(applied)}px` || cols().some((c, i) => c.style.width !== `${applied![i]}px`);
        if (missing) force(applied);
      }
    } finally {
      busy = false;
    }
  }

  // Tooltips for truncated cells, decided on hover (rows are re-rendered all the time).
  const onOver = (e: Event) => {
    let el = e.target instanceof HTMLElement ? e.target : null;
    while (el && el !== table) {
      if (syncOverflowTitle(el)) return;
      if (el.tagName === 'TD' || el.tagName === 'TH') return;
      el = el.parentElement;
    }
  };
  table.addEventListener('mouseover', onOver);

  const mo = new MutationObserver(() => sync());
  if (table.tHead) mo.observe(table.tHead, { childList: true, subtree: true });
  mo.observe(table, { attributes: true, attributeFilter: ['style'] });
  const colgroup = table.querySelector(':scope > colgroup');
  if (colgroup) mo.observe(colgroup, { childList: true, attributes: true, attributeFilter: ['style'], subtree: true });
  sync();

  return {
    update(next: string | { key: string }) {
      const k = typeof next === 'string' ? next : next.key;
      if (k === key) return;
      key = k;
      map = load(key);
      if (applied) clearForced();
      count = 0;
      sync();
    },
    destroy() {
      mo.disconnect();
      table.removeEventListener('mouseover', onOver);
      table.querySelectorAll('.col-resizer').forEach((h) => h.remove());
    },
  };
}
