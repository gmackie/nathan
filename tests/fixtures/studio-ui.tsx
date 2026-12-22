/**
 * NATH-39 test fixture: the Identity Studio page and SPA modules. tests/studio-ui.test.mjs bundles
 * this file with esbuild (node can't import TSX); packages stay external.
 */
export { studioPage } from "../../src/ui/pages/studio/StudioPage.tsx";

export { StudioApp, STUDIO_AREAS, studioRoute, canonicalHash, accountLinks } from "../../src/ui/pages/studio/StudioApp.tsx";

export { visiblePages } from "../../src/ui/pages/studio/areas/index.ts";

export { pageItems, matchesQuery, recordFinders } from "../../src/ui/pages/studio/CommandPalette.tsx";

export { attentionItems } from "../../src/ui/pages/studio/areas/home/attention.ts";

export { START_HERE } from "../../src/ui/pages/studio/areas/home/HomePage.tsx";

export { adminRows } from "../../src/ui/pages/studio/areas/settings/Administrators.tsx";

export { carriesSecret, when, toFacts, factLabel } from "../../src/ui/pages/studio/kit.tsx";

export * as confirmations from "../../src/ui/pages/studio/confirmations.ts";

export { STUDIO_API } from "../../src/ui/pages/studio/api.ts";

export { resolveRoute, routeHref, assertRoutes } from "../../src/ui/pages/studio/routing.ts";
export { UI_MANIFEST } from "../../src/ui/manifest.ts";
export { rewriteTags } from "../../src/ui/csp-styles.ts";
