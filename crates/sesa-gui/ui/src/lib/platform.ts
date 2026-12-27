/** Whether the GUI runs on Windows (WebView2 names it in the user agent; dev mock: `?os=windows`). */
export function isWindows(userAgent: string = navigator.userAgent, search: string = location.search): boolean {
  return new URLSearchParams(search).get('os') === 'windows' || userAgent.includes('Windows NT');
}
