import { afterEach, describe, expect, it, vi } from 'vitest';
import { overflowTitle, resizableColumns } from './columns';

afterEach(() => vi.unstubAllGlobals());

function stubObservers() {
  const disconnect = vi.fn();
  class Observer {
    observe() {}
    disconnect = disconnect;
  }
  vi.stubGlobal('ResizeObserver', Observer);
  vi.stubGlobal('MutationObserver', Observer);
  return disconnect;
}

describe('attachment cleanup', () => {
  it('overflowTitle disconnects both observers', () => {
    const disconnect = stubObservers();
    // a title written by the page makes the first check return without touching the DOM
    const cleanup = overflowTitle({ hasAttribute: () => true } as unknown as HTMLElement);
    expect(disconnect).not.toHaveBeenCalled();
    cleanup();
    expect(disconnect).toHaveBeenCalledTimes(2);
  });

  it('resizableColumns removes its listener, observer and handles', () => {
    const disconnect = stubObservers();
    vi.stubGlobal('localStorage', { getItem: () => null });
    const handle = { remove: vi.fn() };
    const table = {
      tHead: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      querySelector: () => null,
      querySelectorAll: () => [handle],
    };
    const cleanup = resizableColumns('t')(table as unknown as HTMLTableElement) as () => void;
    cleanup();
    expect(table.removeEventListener).toHaveBeenCalledWith(...table.addEventListener.mock.calls[0]);
    expect(disconnect).toHaveBeenCalledTimes(1);
    expect(handle.remove).toHaveBeenCalled();
  });
});
