-- Add the dedicated administrator endpoint for databases that already have Nathan's seeded MCP
-- resource. Keep the old resource and links available while clients move to the new URL.
INSERT OR IGNORE INTO "oauthResource" (
  "id", "identifier", "name", "accessTokenTtl", "refreshTokenTtl", "signingAlgorithm", "signingKeyId", "allowedScopes", "customClaims",
  "dpopBoundAccessTokensRequired", "disabled", "createdAt", "updatedAt", "policyVersion"
)
SELECT lower(hex(randomblob(16))), substr("identifier",1,length("identifier")-4)||'/admin/mcp',
  'Nathan administrator MCP', "accessTokenTtl", "refreshTokenTtl", "signingAlgorithm", "signingKeyId", "allowedScopes", "customClaims", "dpopBoundAccessTokensRequired",
  "disabled", datetime('now'), datetime('now'), 1
FROM "oauthResource"
WHERE "identifier" LIKE 'https://%/mcp' AND instr(substr("identifier",9,length("identifier")-12),'/')=0
  AND "allowedScopes"='["nathan:read","nathan:admin","offline_access"]';

INSERT OR IGNORE INTO "oauthClientResource" ("id","clientId","resourceId","createdAt")
SELECT lower(hex(randomblob(16))), l."clientId", a."identifier", datetime('now')
FROM "oauthClientResource" l
JOIN "oauthResource" r ON r."identifier"=l."resourceId"
JOIN "oauthResource" a ON a."identifier"=substr(r."identifier",1,length(r."identifier")-4)||'/admin/mcp'
WHERE r."identifier" LIKE 'https://%/mcp' AND instr(substr(r."identifier",9,length(r."identifier")-12),'/')=0
  AND r."allowedScopes"='["nathan:read","nathan:admin","offline_access"]'
  AND a."allowedScopes"=r."allowedScopes" AND a."name"='Nathan administrator MCP';

-- These two scopes are only exposed and accepted by the provider when by-role mode is enabled.
UPDATE "oauthResource" SET "allowedScopes"='["nathan:read","nathan:admin","offline_access","nathan:member","nathan:groups.manage"]'
WHERE "identifier" LIKE 'https://%/mcp' AND instr(substr("identifier",9,length("identifier")-12),'/')=0
  AND "allowedScopes"='["nathan:read","nathan:admin","offline_access"]';
