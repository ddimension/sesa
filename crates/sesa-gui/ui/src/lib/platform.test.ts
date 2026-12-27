import { describe, expect, it } from 'vitest';
import { isWindows } from './platform';

describe('isWindows', () => {
  it('reads the user agent of WebView2 and the mock switch', () => {
    expect(isWindows('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/140', '')).toBe(true);
    expect(isWindows('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605', '')).toBe(false);
    expect(isWindows('Mozilla/5.0 (X11; Linux x86_64)', '?os=windows')).toBe(true);
  });
});
