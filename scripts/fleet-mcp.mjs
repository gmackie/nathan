#!/usr/bin/env node
// Local operator MCP. T3 can start this process from any project. Tool inputs
// cannot select an issuer, account, shell command, secret path or destination.
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { configuration, runFleet } from "./lib/fleet-run.mjs";
import { FleetStop } from "./lib/fleet-client.mjs";

process.chdir(fileURLToPath(new URL("../", import.meta.url)));

const server = new McpServer({ name: "nathan-fleet", version: "1.0.0" });

let active,
  state = { phase: "idle" };

const reply = (value, isError = false) => ({ content: [{ type: "text", text: JSON.stringify(value) }], isError });
const stop = (error) => (error instanceof FleetStop ? error.message : "check_configuration_or_reauthorize");

const confirmation = (action, { plan, forgeServer, forgeAppId }) =>
  "CONFIRM " +
  (action === "prepare" ? "SAME OWNER AND PREPARE " : "DEPLOYED AND ACTIVATE ") +
  plan.app +
  "/" +
  plan.stage +
  " " +
  plan.hostname +
  " " +
  forgeServer +
  " " +
  forgeAppId;

server.registerTool(
  "fleet_plan",
  {
    description:
      "Check inventory, issuer discovery and operator configuration for the pinned target. Does not provision or sign in.",
    inputSchema: {},
    annotations: { readOnlyHint: true }
  },
  async () => {
    try {
      const config = configuration(process.env);
      const plan = await runFleet(config, "plan", { signal: new AbortController().signal, report() {} });

      return reply({ ...plan, prepare: confirmation("prepare", config), activate: confirmation("activate", config) });
    } catch (error) {
      return reply({ reason: stop(error) }, true);
    }
  }
);

server.registerTool(
  "fleet_verify",
  {
    description:
      "Check the deployed app's recent owner code exchange with Nathan. The application must verify its own session.",
    inputSchema: {},
    annotations: { readOnlyHint: true }
  },
  async () => {
    try {
      return reply(
        await runFleet(configuration(process.env), "verify", { signal: new AbortController().signal, report() {} })
      );
    } catch (error) {
      return reply({ reason: stop(error) }, true);
    }
  }
);

server.registerTool(
  "fleet_status",
  {
    description: "Check progress and the next owner or deployment step. No codes or browser links.",
    inputSchema: {},
    annotations: { readOnlyHint: true }
  },
  async () => reply(state)
);

server.registerTool(
  "fleet_abort",
  {
    description: "Cancel the local run. Keeps completed registrations and installations. Does not undo decisions.",
    inputSchema: {}
  },
  async () => {
    active?.abort();

    return reply({ stopping: Boolean(active) });
  }
);

for (const action of ["prepare", "activate"]) {
  server.registerTool(
    "fleet_" + action,
    {
      description:
        action === "prepare"
          ? "Start or resume provisioning, same-owner parent connection, hosted owner enrollment and sealed app delivery. Confirm the exact plan. Poll fleet_status."
          : "After application deployment, request hosted passkey approval, then verify activation. Poll fleet_status.",
      inputSchema: {
        confirm: z.string(),
        retryApproval: z
          .boolean()
          .optional()
          .describe("Explicitly replace a lost or denied approval at the owner's request.")
      }
    },
    async ({ confirm, retryApproval }) => {
      if (active) return reply({ reason: "run_in_progress" }, true);

      try {
        const config = configuration(process.env);

        if (!config.writes || confirm !== confirmation(action, config))
          return reply({ reason: "operator_confirmation_required" }, true);
        active = new AbortController();
        const { signal } = active;

        const report = (phase) => {
          state = { action, phase, running: true };
        };

        void runFleet(config, action, { signal, report, retry: retryApproval })
          .then(
            (result) => {
              state = { action, ...result, running: false };
            },
            (error) => {
              state = { ...state, running: false, reason: signal.aborted ? "aborted" : stop(error) };
            }
          )
          .finally(() => {
            active = undefined;
          });

        return reply(state);
      } catch (error) {
        return reply({ reason: stop(error) }, true);
      }
    }
  );
}

process.stdin.once("end", () => active?.abort());

await server.connect(new StdioServerTransport());
