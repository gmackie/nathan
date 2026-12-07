/** NATH-67: island bundle for /people (the people directory, src/ui/pages/people/). */
import { hydrateIslands } from "../client/hydrate.tsx";
import { PeopleApp } from "../pages/people/PeopleApp.tsx";

hydrateIslands("people", PeopleApp);
