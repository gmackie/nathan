/**
 * NATH-67 test fixture: the /people pages, the people client's date helpers, the Studio panel and
 * its confirmation. tests/people-ui.test.mjs bundles this file with esbuild.
 */
export { peoplePage } from "../../src/ui/pages/people/PeoplePage.tsx";

export { dateRange, initials, tenure, localToday, photoUrl } from "../../src/ui/pages/people/people-client.ts";

export { STUDIO_AREAS, studioRoute } from "../../src/ui/pages/studio/StudioApp.tsx";
export * as confirmations from "../../src/ui/pages/studio/confirmations.ts";
export { rewriteTags } from "../../src/ui/csp-styles.ts";
