/** NATH-65: island bundle for /groups (group owners' management, src/ui/pages/groups/). */
import { hydrateIslands } from "../client/hydrate.tsx";
import { OwnerGroupsApp } from "../pages/groups/OwnerGroupsApp.tsx";

hydrateIslands("groups", OwnerGroupsApp);
