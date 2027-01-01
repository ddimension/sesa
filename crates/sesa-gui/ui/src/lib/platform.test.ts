import { describe, expect, it } from 'vitest';
import { isMacos, isWindows } from './platform';

describe('isWindows', () => {
  it('reads the user agent of WebView2 and the mock switch', () => {
    expect(isWindows('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/140', '')).toBe(true);
    expect(isWindows('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605', '')).toBe(false);
    expect(isWindows('Mozilla/5.0 (X11; Linux x86_64)', '?os=windows')).toBe(true);
  });
});

describe('isMacos', () => {
  it('reads the user agent of WKWebView and the mock switch', () => {
    expect(isMacos('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605', '')).toBe(true);
    expect(isMacos('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605', '')).toBe(false);
    expect(isMacos('Mozilla/5.0 (X11; Linux x86_64)', '?os=macos')).toBe(true);
  });
});
