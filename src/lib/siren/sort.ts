export function sortRows<T>(
  rows: T[],
  key: string,
  dir: "asc" | "desc",
  value: (row: T, key: string) => string | number,
): T[] {
  const copy = [...rows];
  copy.sort((a, b) => {
    const left = value(a, key);
    const right = value(b, key);
    const emptyL = left === "" || left === undefined;
    const emptyR = right === "" || right === undefined;
    if (emptyL && emptyR) return 0;
    if (emptyL) return 1;
    if (emptyR) return -1;
    const cmp =
      typeof left === "number" && typeof right === "number"
        ? left - right
        : String(left).localeCompare(String(right));
    return dir === "asc" ? cmp : -cmp;
  });
  return copy;
}

export function ariaSort(
  active: boolean,
  dir: "asc" | "desc",
): "ascending" | "descending" | "none" {
  if (!active) return "none";
  return dir === "asc" ? "ascending" : "descending";
}
