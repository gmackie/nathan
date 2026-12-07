import { renderToString } from "react-dom/server";
import { GroupApprovalRecord } from "../../src/ui/pages/groups/GroupApprovalPanel.tsx";
import type { GroupApprovalState } from "../../src/shared/open-approval.ts";
export { approvalConfirmation } from "../../src/ui/pages/groups/GroupApprovalPanel.tsx";
export { approvalIdFromSearch, approvalRecordLink, groupIdFromHash } from "../../src/ui/pages/groups/routes.ts";
export { rewriteTags } from "../../src/ui/csp-styles.ts";
export function renderApproval(data: GroupApprovalState, admin = false) {
  return renderToString(<GroupApprovalRecord data={data} admin={admin} />);
}
