const RETRY_DELAYS_MS = [250, 500, 1000, 5000];

/** Retry individual downloads, including connections lost after the headers arrive. */
export async function fetchText(url: string): Promise<{ status: number; text: string | null }> {
  for (let attempt = 0; ; attempt++) {
    const delay = RETRY_DELAYS_MS[attempt];
    try {
      const response = await fetch(url);
      const { status } = response;
      if (response.ok) {
        return { status, text: await response.text() };
      }

      await response.body?.cancel();
      const retryable = status === 408 || status === 429 || status >= 500;
      if (!retryable || delay === undefined) {
        return { status, text: null };
      }
    } catch (error) {
      if (delay === undefined) {
        throw error;
      }
    }
    await new Promise((resolve) => globalThis.setTimeout(resolve, delay));
  }
}
