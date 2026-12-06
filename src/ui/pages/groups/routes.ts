/** A group bookmark stays in the owner portal; no Studio API access is implied. */
export function groupIdFromHash(hash: string): string | null {
  const match = /^#\/groups\/([^/?#]+)\/?$/.exec(hash);
  if (!match) return null;
  try {
    const id = decodeURIComponent(match[1]);
    return id && id.length <= 64 && id !== "." && id !== ".." && !/[\u0000-\u001f\u007f]/.test(id) ? id : null;
  } catch { return null; }
}
