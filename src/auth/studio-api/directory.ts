/** NATH-61 Studio API v1: users' directory attributes, Studio overrides, the level ladder and adapter priority. */
import { directoryProfile, directorySettings, applyDirectoryOperation, DirectoryRefusal } from "../directory-attributes";
import type { StudioRoute } from "./router";
import { rejected, studioError } from "./http";
import { noInput, directoryUserQuery, directoryInput } from "./schemas";

const refusal = (error: unknown) => rejected(error instanceof DirectoryRefusal ? error.message : "Directory change rejected");

export const routes: StudioRoute[] = [
  { method: "GET", path: "/directory/user", action: "directory.user.read", input: directoryUserQuery,
    refusal: () => studioError(404, "not_found", "User not found"), run: ({ env }, q) => directoryProfile(env, q.id) },
  { method: "GET", path: "/directory/settings", action: "directory.settings.read", input: noInput, run: ({ env }) => directorySettings(env) },
  { method: "POST", path: "/directory", action: "directory.apply", input: directoryInput, maxBytes: 32768,
    refusal, run: ({ env, actor }, body) => applyDirectoryOperation(env, body, actor) }
];
