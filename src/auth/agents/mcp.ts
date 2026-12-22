/** A separate MCP catalog for device principals. Never pass these callers to the human dispatcher. */
import { z } from "zod";
import { textContent } from "../../mcp/protocol.mjs";
import type { AuthEnv } from "../env.ts";
import { McpReadError } from "../mcp-read-model.ts";
import { agentStatus, PlanBody, PlanId, readPlan, submitPlan, type Agent } from "./api.ts";
import { JsonRecord, type JsonObject } from "./json.ts";

export type AgentPrincipal = { principal_kind: "agent"; agent: Agent };

const empty = z.strictObject({});
const planStatus = z.strictObject({ planId: PlanId });

const tool = (name: string, description: string, schema: z.ZodType, readOnlyHint: boolean) => ({
  name, description, inputSchema: z.toJSONSchema(schema, { target: "draft-7", io: "input" }), annotations: { readOnlyHint }
});

const reads = [
  tool("nathan_agent_status", "Read your own enrolled identity and owner.", empty, true),
  tool("nathan_plan_status", "Read your own plan and step receipts. Does not repeat its approval link.", planStatus, true)
];

const submit = tool("nathan_plan_submit", "Submit ordered Nathan admin tool calls with exact confirm strings. An existing standing grant can cover a single ordinary operation. All other plans require a passkey decision.", PlanBody, false);
const resume = tool("nathan_plan_resume", "Recheck authorized delivery and deployment of your approved registration. Accepts only the original plan ID.", planStatus, false);
const argumentsForCall = z.strictObject({ name: z.string(), arguments: JsonRecord.default({}) });

export function agentTools(env: AuthEnv) {
  return env.NATHAN_MCP_WRITE_ENABLED === "true" ? [...reads, submit, resume] : reads;
}

export async function callAgentTool(env: AuthEnv, principal: AgentPrincipal, input: JsonObject) {
  const call = argumentsForCall.safeParse(input);

  if (!call.success) throw new McpReadError("Invalid agent tool call");

  const { name, arguments: args } = call.data;
  const { agent } = principal;
  let response: Response;

  if (name === "nathan_agent_status" && empty.safeParse(args).success) {
    response = await agentStatus(env, agent);
  } else if (name === "nathan_plan_status") {
    const status = planStatus.safeParse(args);

    if (!status.success) throw new McpReadError("Give the plan ID");

    response = await readPlan(env, agent, status.data.planId);
  } else if (name === "nathan_plan_resume" && env.NATHAN_MCP_WRITE_ENABLED === "true") {
    const status = planStatus.safeParse(args);

    if (!status.success) throw new McpReadError("Give only the plan ID");
    const { resumeOnboarding } = await import("./onboarding.ts");
    response = await resumeOnboarding(env, agent, status.data.planId);
  } else if (name === "nathan_plan_submit" && env.NATHAN_MCP_WRITE_ENABLED === "true") {
    const request = PlanBody.safeParse(args);

    if (!request.success) throw new McpReadError("Invalid plan arguments");

    response = await submitPlan(env, agent, request.data);
  } else {
    throw new McpReadError("Unknown agent tool or invalid arguments");
  }

  const result = JsonRecord.parse(await response.json());

  if (!response.ok) return { resultType: "complete", isError: true,
    content: [{ type: "text", text: z.string().catch("Agent request failed").parse(result.error) }] };

  return textContent(result);
}
