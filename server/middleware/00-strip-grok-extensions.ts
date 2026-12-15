/**
 * Removes the platform "Created with Grok / Remix" script
 * (https://grok.com/grok-app-builder/extensions.js) from HTML responses.
 *
 * The platform middleware (grok-pwa.ts) injects that script into every HTML
 * document. This app tells visitors it makes no third-party requests, so the
 * script is stripped here. Middleware files run in filename order, and this
 * name sorts before "grok-pwa.ts", so this wraps the platform middleware and
 * sees the response after the script has been injected.
 */
const EXTENSIONS_SCRIPT =
  /<script\b[^>]*\bsrc\s*=\s*["'][^"']*\/grok-app-builder\/extensions\.js[^"']*["'][^>]*>\s*<\/script>/gi;

export default async function stripGrokExtensions(
  _event: unknown,
  next: () => unknown | Promise<unknown>,
): Promise<unknown> {
  const result = await next();
  if (
    result instanceof Response &&
    String(result.headers.get("content-type") ?? "").includes("text/html") &&
    !result.headers.get("content-encoding")
  ) {
    const html = await result.text();
    if (!html.includes("/grok-app-builder/extensions.js")) {
      return new Response(html, {
        status: result.status,
        statusText: result.statusText,
        headers: result.headers,
      });
    }
    const headers = new Headers(result.headers);
    headers.delete("content-length");
    return new Response(html.replace(EXTENSIONS_SCRIPT, ""), {
      status: result.status,
      statusText: result.statusText,
      headers,
    });
  }
  return result;
}
