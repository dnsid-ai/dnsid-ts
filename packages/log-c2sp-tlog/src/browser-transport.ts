/** Browser builds must inject a browser resource fetcher, not the Node transport. */
export function createSsrfSafeFetch(..._args: unknown[]): never {
  throw new Error('Node DNS/connection checks are unavailable in browsers; inject createBrowserC2spResourceFetcher with trusted log origins');
}
