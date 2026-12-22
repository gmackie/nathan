/**
 * NATH-65 test fixture: the owners' /groups page, the shared group workspace's rule model, and the
 * Studio group confirmations. tests/groups-ui.test.mjs bundles this file with esbuild.
 */
export { groupsPage } from "../../src/ui/pages/groups/GroupsPage.tsx";

export { toRule, fromRule, emptyModel, condition } from "../../src/ui/pages/groups/rule-model.ts";

import { renderToString } from "react-dom/server";
import { GroupList, type GroupClient } from "../../src/ui/pages/groups/GroupWorkspace.tsx";

export { draftFrom, draftRule } from "../../src/ui/pages/groups/GroupWorkspace.tsx";

export { groupIdFromHash, approvalRecordLink } from "../../src/ui/pages/groups/routes.ts";

export function renderGroupCards(data: unknown, admin: boolean) {
  const client: GroupClient = { admin, list: async () => data, detail: async () => ({}), preview: async () => ({}), apply: async () => ({}) };

  return renderToString(<GroupList client={client} data={data} open={() => {}} />);
}

export { STUDIO_AREAS, studioRoute, canonicalHash } from "../../src/ui/pages/studio/StudioApp.tsx";
export * as confirmations from "../../src/ui/pages/studio/confirmations.ts";
export { rewriteTags } from "../../src/ui/csp-styles.ts";
export { validateRule } from "../../src/shared/group-rules.mjs";
