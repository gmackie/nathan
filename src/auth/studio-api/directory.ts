/** NATH-61 Studio API v1: users' directory attributes, Studio overrides, the level ladder and adapter priority. */
import { directoryProfile, directorySettings, applyDirectoryOperation, DirectoryRefusal } from "../directory-attributes";
import { listPeople, peoplePerson, peopleOrg, PeopleDirectoryRefusal } from "../people-directory";
import type { StudioRoute } from "./router";
import { rejected, studioError } from "./http";
import { noInput, directoryUserQuery, directoryInput, peopleDirectoryQuery, peoplePersonQuery, peopleOrgQuery } from "./schemas";

const refusal = (error: unknown) => rejected(error instanceof DirectoryRefusal ? error.message : "Directory change rejected");
const peopleRefusal = (error: unknown) => error instanceof PeopleDirectoryRefusal && error.reason === "not_found"
  ? studioError(404, "not_found", "Person not found")
  : error instanceof PeopleDirectoryRefusal ? studioError(400, "validation_failed", "Invalid directory query")
  : rejected("Directory read unavailable");

export const routes: StudioRoute[] = [
  { method: "GET", path: "/directory/people", action: "directory.people.read", input: peopleDirectoryQuery,
    refusal: peopleRefusal, run: ({ env }, q) => listPeople(env, q) },
  { method: "GET", path: "/directory/person", action: "directory.person.read", input: peoplePersonQuery,
    refusal: peopleRefusal, run: ({ env }, q) => peoplePerson(env, q) },
  { method: "GET", path: "/directory/org", action: "directory.org.read", input: peopleOrgQuery,
    refusal: peopleRefusal, run: ({ env }, q) => peopleOrg(env, q) },
  { method: "GET", path: "/directory/user", action: "directory.user.read", input: directoryUserQuery,
    refusal: () => studioError(404, "not_found", "User not found"), run: ({ env }, q) => directoryProfile(env, q.id) },
  { method: "GET", path: "/directory/settings", action: "directory.settings.read", input: noInput, run: ({ env }) => directorySettings(env) },
  { method: "POST", path: "/directory", action: "directory.apply", input: directoryInput, maxBytes: 32768,
    refusal, run: ({ env, actor }, body) => applyDirectoryOperation(env, body, actor) }
];
