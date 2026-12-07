/** NATH-67 Studio API v1: people directory settings (on or off, who is in it, visible fields, celebrations). */
import { peopleAdminSettings, setPeopleSettings, PeopleRefusal } from "../people/service";
import type { StudioRoute } from "./router";
import { rejected } from "./http";
import { noInput, peopleSettingsInput } from "./schemas";

const refusal = (error: unknown) => rejected(error instanceof PeopleRefusal ? error.message : "People settings change rejected");

export const routes: StudioRoute[] = [
  { method: "GET", path: "/people/settings", action: "people.settings.read", input: noInput, run: ({ env }) => peopleAdminSettings(env) },
  { method: "POST", path: "/people/settings", action: "people.settings.apply", input: peopleSettingsInput, maxBytes: 4096,
    refusal, run: ({ env, actor }, body) => setPeopleSettings(env, body, actor) }
];
