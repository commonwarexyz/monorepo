import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fetchText } from "./download.ts";

describe("fetchText", () => {
  const url = "https://example.com/Cargo.toml";
  const request = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", request);
  });

  afterEach(() => {
    request.mockReset();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("retries a connection lost while reading the body", async () => {
    const interrupted = new Response();
    vi.spyOn(interrupted, "text").mockRejectedValue(new Error("Network connection lost."));
    request.mockResolvedValueOnce(interrupted).mockResolvedValueOnce(new Response("manifest"));

    const result = fetchText(url);
    await vi.runAllTimersAsync();
    await expect(result).resolves.toEqual({ status: 200, text: "manifest" });
    expect(request).toHaveBeenCalledTimes(2);
    expect(request).toHaveBeenLastCalledWith(url);
  });

  it("backs off and stops after four retries", async () => {
    const error = new Error("Network connection lost.");
    request.mockRejectedValue(error);
    const result = expect(fetchText(url)).rejects.toBe(error);
    for (const [attempt, delay] of [250, 500, 1000, 5000].entries()) {
      await vi.advanceTimersByTimeAsync(delay - 1);
      expect(request).toHaveBeenCalledTimes(attempt + 1);
      await vi.advanceTimersByTimeAsync(1);
    }
    await result;
    expect(request).toHaveBeenCalledTimes(5);
  });

  it.each([408, 429, 503])("retries HTTP %i", async (status) => {
    const failed = new Response("unavailable", { status });
    request.mockResolvedValueOnce(failed).mockResolvedValueOnce(new Response("ok"));
    const result = fetchText(url);
    await vi.runAllTimersAsync();
    await expect(result).resolves.toEqual({ status: 200, text: "ok" });
    expect(failed.bodyUsed).toBe(true);
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("returns the last HTTP error after exhausting retries", async () => {
    request.mockResolvedValue(new Response(null, { status: 503 }));
    const result = fetchText(url);
    await vi.runAllTimersAsync();
    await expect(result).resolves.toEqual({ status: 503, text: null });
    expect(request).toHaveBeenCalledTimes(5);
  });

  it("returns a missing file without retrying", async () => {
    request.mockResolvedValue(new Response(null, { status: 404 }));
    await expect(fetchText(url)).resolves.toEqual({ status: 404, text: null });
    expect(request).toHaveBeenCalledTimes(1);
  });
});
