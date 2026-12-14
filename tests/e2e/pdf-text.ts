import { inflateSync } from "node:zlib";

type PdfObj = { raw: string; data: string | null };

function utf16(hex: string): string {
  let out = "";
  for (let i = 0; i < hex.length; i += 4) {
    const code = Number.parseInt(hex.slice(i, i + 4), 16);
    if (!Number.isNaN(code)) out += String.fromCodePoint(code);
  }
  return out;
}

function parseCMap(text: string): Map<number, string> {
  const map = new Map<number, string>();
  let mode: "" | "bf" | "range" = "";
  for (const line of text.split(/\r?\n/)) {
    if (line.includes("beginbfchar")) {
      mode = "bf";
      continue;
    }
    if (line.includes("endbfchar") || line.includes("endbfrange")) {
      mode = "";
      continue;
    }
    if (line.includes("beginbfrange")) {
      mode = "range";
      continue;
    }
    if (mode === "bf") {
      const match = line.match(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/);
      if (match?.[1] && match[2]) map.set(Number.parseInt(match[1], 16), utf16(match[2]));
    } else if (mode === "range") {
      const array = line.match(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*\[(.*)\]/);
      if (array?.[1] && array[3]) {
        const start = Number.parseInt(array[1], 16);
        [...array[3].matchAll(/<([0-9A-Fa-f]+)>/g)].forEach((code, index) => {
          if (code[1]) map.set(start + index, utf16(code[1]));
        });
        continue;
      }
      const simple = line.match(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/);
      if (simple?.[1] && simple[2] && simple[3]) {
        const start = Number.parseInt(simple[1], 16);
        const end = Number.parseInt(simple[2], 16);
        const dest = Number.parseInt(simple[3], 16);
        for (let i = start; i <= end && i - start < 20000; i += 1) {
          map.set(i, String.fromCodePoint(dest + (i - start)));
        }
      }
    }
  }
  return map;
}

function decodeLiteral(body: string): string {
  return body
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, "\r")
    .replace(/\\t/g, "\t")
    .replace(/\\\(/g, "(")
    .replace(/\\\)/g, ")")
    .replace(/\\\\/g, "\\")
    .replace(/\\(\d{1,3})/g, (_, oct: string) => String.fromCharCode(Number.parseInt(oct, 8)));
}

function decodeHex(hex: string, cmap: Map<number, string>): string {
  let out = "";
  for (let i = 0; i < hex.length; i += 4) {
    out += cmap.get(Number.parseInt(hex.slice(i, i + 4), 16)) ?? "";
  }
  return out;
}

function loadPdf(buf: Buffer): Map<number, PdfObj> {
  const raw = buf.toString("latin1");
  const objects = new Map<number, PdfObj>();
  const starts = [...raw.matchAll(/(\d+)\s+\d+\s+obj/g)].map((match) => ({
    n: Number(match[1]),
    i: (match.index ?? 0) + match[0].length,
  }));
  for (const start of starts) {
    const end = raw.indexOf("endobj", start.i);
    const body = raw.slice(start.i, end === -1 ? undefined : end);
    let data: string | null = null;
    const marker = body.match(/stream\r?\n/);
    if (marker?.index !== undefined) {
      const dataStart = marker.index + marker[0].length;
      let dataEnd = body.indexOf("endstream", dataStart);
      if (dataEnd < 0) dataEnd = body.length;
      if (dataEnd > dataStart && body[dataEnd - 1] === "\n") dataEnd -= 1;
      if (dataEnd > dataStart && body[dataEnd - 1] === "\r") dataEnd -= 1;
      const bytes = Buffer.from(body.slice(dataStart, dataEnd), "latin1");
      try {
        data = inflateSync(bytes).toString("latin1");
      } catch {
        data = null;
      }
    }
    objects.set(start.n, { raw: body, data });
  }
  return objects;
}

/** Chromium prints text as CID glyphs. Map them through each font's ToUnicode CMap. */
export function pdfText(buf: Buffer): string {
  const objects = loadPdf(buf);
  const unicodeByFontObj = new Map<number, Map<number, string>>();
  for (const [num, obj] of objects) {
    const ref = obj.raw.match(/\/ToUnicode\s+(\d+)\s+0\s+R/);
    const stream = ref?.[1] ? objects.get(Number(ref[1]))?.data : null;
    if (stream) unicodeByFontObj.set(num, parseCMap(stream));
  }
  const fontName = new Map<string, Map<number, string>>();
  for (const obj of objects.values()) {
    const dict = obj.raw.match(/\/Font\s*<<([\s\S]*?)>>/);
    if (!dict?.[1]) continue;
    for (const match of dict[1].matchAll(/\/(F\d+)\s+(\d+)\s+0\s+R/g)) {
      const cmap = match[2] ? unicodeByFontObj.get(Number(match[2])) : undefined;
      if (match[1] && cmap) fontName.set(match[1], cmap);
    }
  }
  let cmap = fontName.values().next().value as Map<number, string> | undefined;
  let text = "";
  for (const obj of objects.values()) {
    if (!obj.data?.includes("Tj")) continue;
    const pattern =
      /\/(F\d+)\s+[0-9.]+\s+Tf|<([0-9A-Fa-f]+)>\s*Tj|\(((?:\\.|[^\\)])*)\)\s*Tj|\[([\s\S]*?)\]\s*TJ/g;
    for (const match of obj.data.matchAll(pattern)) {
      if (match[1]) {
        cmap = fontName.get(match[1]) ?? cmap;
        continue;
      }
      if (!cmap) continue;
      if (match[2]) text += decodeHex(match[2], cmap);
      else if (match[3] !== undefined) text += decodeLiteral(match[3]);
      else if (match[4]) {
        for (const piece of match[4].matchAll(/<([0-9A-Fa-f]+)>|\(((?:\\.|[^\\)])*)\)/g)) {
          if (piece[1]) text += decodeHex(piece[1], cmap);
          else if (piece[2] !== undefined) text += decodeLiteral(piece[2]);
        }
      }
    }
    text += "\n";
  }
  return text;
}

export function pdfPages(buf: Buffer): number {
  const raw = buf.toString("latin1");
  const counts = [...raw.matchAll(/\/Type\s*\/Pages\b[\s\S]{0,300}?\/Count\s+(\d+)/g)].map(
    (match) => Number(match[1]),
  );
  if (counts.length) return Math.max(...counts);
  return (raw.match(/\/Type\s*\/Page(?!s)/g) ?? []).length;
}
