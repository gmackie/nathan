/** A group bookmark stays in the owner portal; no Studio API access is implied. */
export function groupIdFromHash(hash: string): string | null {
  const match = /^#\/groups\/([^/?#]+)\/?$/.exec(hash);
  if (!match) return null;
  try {
    const id = decodeURIComponent(match[1]);
    return id && id.length <= 80 && id !== "." && id !== ".." && !/[\u0000-\u001f\u007f]/.test(id) ? id : null;
  } catch { return null; }
}

/** A shared approval link pins both the group and durable request, on the current authorized UI. */
export function approvalIdFromSearch(search: string, groupId: string): string | null {
  const query = new URLSearchParams(search);
  if (query.getAll("approval").length !== 1 || query.getAll("approvalGroup").length !== 1 || query.get("approvalGroup") !== groupId) return null;
  const id = query.get("approval");
  return id && /^nhc_[a-f0-9]{64}$/.test(id) ? id : null;
}

export function approvalRecordLink(admin: boolean, groupId: string, requestId: string): string {
  const query = new URLSearchParams({ approval: requestId, approvalGroup: groupId });
  return (admin ? "/studio" : "/groups") + "?" + query.toString() + "#/groups/" + encodeURIComponent(groupId);
}
