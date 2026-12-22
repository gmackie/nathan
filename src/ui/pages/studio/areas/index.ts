/**
 * The seven Studio areas, in sidebar order. Each is its own file that declares its pages, record
 * routes and old links (see ./types.ts); a stream that rebuilds one area edits that file and the
 * area's folder, and nothing here.
 */
import { assertRoutes } from "../routing.ts";
import { activityArea } from "./activity.tsx";
import { applicationsArea } from "./applications.tsx";
import { homeArea } from "./home.tsx";
import { mcpArea } from "./mcp.tsx";
import { peopleArea } from "./people.tsx";
import { settingsArea } from "./settings.tsx";
import { signInArea } from "./sign-in.tsx";
import type { AreaPage, StudioArea, StudioContext } from "./types.ts";

export const STUDIO_AREAS: readonly StudioArea[] = [homeArea, peopleArea, applicationsArea, mcpArea, signInArea, activityArea, settingsArea];

assertRoutes(STUDIO_AREAS);

/** The pages of an area this instance shows (the fleet pages depend on its role). */
export function visiblePages(area: StudioArea, flags: Pick<StudioContext, "fleet" | "fleetChild">): AreaPage[] {
  return area.pages.filter(page => !page.visible || page.visible(flags));
}

export type { AreaIcon, AreaPage, FoundRecord, RecordContext, RecordFinder, StudioArea, StudioContext } from "./types.ts";
