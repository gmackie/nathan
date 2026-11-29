import { open } from "node:fs/promises";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";
import { CloudflareClient } from "./lib/cloudflare.mjs";
import { normalizeEmail } from "../src/auth/admission-policy.mjs";

const HELP = `node scripts/kanbanger-invitations.mjs --account <Cloudflare account ID> --database <Kanbanger D1 UUID> --issuer <Nathan issuer URL> [--output <new private JSON file>]

Without --output, report counts only. To preview an export against Nathan, open Studio → Account admission and invitations and choose the file. Requires CLOUDFLARE_API_TOKEN with read access to the source D1 database.`;

export async function exportInvitations(client, database, issuer) {
  const target = new URL(issuer);
  if (target.protocol !== "https:" || target.origin + "/api/auth" !== issuer) throw Error("Expected an exact HTTPS Nathan issuer ending in /api/auth.");
  if (!/^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/.test(database)) throw Error("Invalid source D1 UUID.");
  const addresses = new Set();
  let cursor = "";
  for (;;) {
    const rows = await client.queryDatabase(database,
      'SELECT id,email FROM "user" WHERE email_verified=1 AND id>? ORDER BY id LIMIT 250', [cursor]);
    for (const row of rows) {
      const email = normalizeEmail(row.email);
      if (!email) throw Error("A verified source account has an invalid address. Correct it and rerun.");
      addresses.add(email);
    }
    if (rows.length < 250) break;
    cursor = rows[rows.length - 1].id;
  }
  return { source: "kanbanger", database, issuer, emails: [...addresses].sort() };
}

async function main() {
  const { values } = parseArgs({ options: {
    account: { type: "string" }, database: { type: "string" }, issuer: { type: "string" },
    output: { type: "string" }, help: { type: "boolean" },
  } });
  if (values.help) return console.log(HELP);
  if (!/^[a-f\d]{32}$/.test(values.account ?? "") || !values.database || !values.issuer) throw Error(HELP);
  const data = await exportInvitations(new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, values.account), values.database, values.issuer);
  if (values.output) {
    const file = await open(values.output, "wx", 0o600);
    try { await file.writeFile(JSON.stringify(data)); } finally { await file.close(); }
  }
  console.log(`${data.emails.length} distinct verified addresses. ${values.output ? "Private export written." : "Dry run complete."} No invitations created.`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
