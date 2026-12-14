export type GeoPoint = { city: string; lat: number; lon: number; note: string };

/** Illustrative only. Documentation ranges have no real location. */
export const GEO: Record<string, GeoPoint> = {
  "192.0.2.50": {
    city: "Cedar Hollow (illustrative)",
    lat: 36.1627,
    lon: -86.7816,
    note: "HQ campus",
  },
  "198.51.100.200": {
    city: "Port Meridian (illustrative)",
    lat: 51.5074,
    lon: -0.1278,
    note: "Far city",
  },
  "10.20.2.15": {
    city: "Cedar Hollow build lab (illustrative)",
    lat: 36.17,
    lon: -86.79,
    note: "Internal",
  },
  "10.20.3.21": {
    city: "Cedar Hollow finance (illustrative)",
    lat: 36.16,
    lon: -86.78,
    note: "Internal",
  },
  "10.20.9.9": {
    city: "Cedar Hollow SOC (illustrative)",
    lat: 36.15,
    lon: -86.77,
    note: "Scanner",
  },
};

export function haversineKm(
  a: { lat: number; lon: number },
  b: { lat: number; lon: number },
): number {
  const toRad = (value: number) => (value * Math.PI) / 180;
  const dLat = toRad(b.lat - a.lat);
  const dLon = toRad(b.lon - a.lon);
  const lat1 = toRad(a.lat);
  const lat2 = toRad(b.lat);
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(h)));
}

export function ipv4Parts(ip: string): number[] | null {
  const bits = ip.split(".");
  if (bits.length !== 4) return null;
  const nums = bits.map((part) => {
    if (!/^\d{1,3}$/.test(part)) return NaN;
    if (part.length > 1 && part.startsWith("0")) return NaN;
    return Number(part);
  });
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

export function isPrivate(ip: string): boolean {
  const parts = ipv4Parts(ip);
  if (!parts) return ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd");
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function isDocumentation(ip: string): boolean {
  const parts = ipv4Parts(ip);
  if (!parts) return ip.toLowerCase().startsWith("2001:db8:");
  const [a, b, c] = parts;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

export function isLoopback(ip: string): boolean {
  const parts = ipv4Parts(ip);
  if (!parts) return ip === "::1";
  return parts[0] === 127;
}

export function isLinkLocal(ip: string): boolean {
  const parts = ipv4Parts(ip);
  if (!parts) return ip.toLowerCase().startsWith("fe80:");
  return parts[0] === 169 && parts[1] === 254;
}

export function classifyIp(ip: string): string {
  if (isLoopback(ip)) return "Loopback";
  if (isLinkLocal(ip)) return "Link-local";
  if (isPrivate(ip)) return "Internal (RFC1918)";
  if (isDocumentation(ip)) return "Documentation range (illustrative external)";
  return "Public";
}
