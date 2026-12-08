# ClassCheck tokens, UserInfo and logout

| Environment | Issuer | API resource | Web client logout return |
| --- | --- | --- | --- |
| Staging | `https://beta.classcheck.io/api/auth` | `https://beta.classcheck.io/api` | `https://beta.classcheck.io/sign-in` |
| Production | `https://classcheck.io/api/auth` | `https://classcheck.io/api` | `https://classcheck.io/sign-in` |

Use the stage's private `NathanAppAuth` binding for discovery, JWKS, authorization, token exchange, UserInfo and logout. The issuer and resource use the public ClassCheck origin. Register each client explicitly, link it to its stage's resource, and send the exact `resource` during authorization, code exchange and refresh.

## Resolve a sign-in

1. Verify the ID token against the stage's JWKS with EdDSA, the exact issuer and the web client ID as audience. Verify expiration and match the nonce to the authorization request. The public-subject client's `sub` is the immutable Nathan user ID. Resolve the stage's verified `(iss, sub)` to the previously provisioned ClassCheck user ID.
2. Send the access token as a bearer credential to `GET /api/auth/oauth2/userinfo` over the binding. Match the returned `sub` to the verified ID token. The `email` scope supplies `email` and `email_verified` here. The `profile` scope supplies available name and picture fields. Account links always use the verified issuer and subject.
3. For API requests, require an RFC 9068 access token with header `typ: at+jwt`, EdDSA signature, a trusted `kid`, the stage's exact issuer, its API resource in `aud`, and a current validity window. The maximum access token lifetime is 900 seconds. With `openid`, the audience also contains the issuer's `/oauth2/userinfo` URL. Check the expected `client_id`, `principal_kind` and granted scopes for the operation. A user token includes `sid` and a Nathan user `sub`. A client-credentials token has `principal_kind: machine` for a standard machine client, and its subject is the client ID. Resolve the stage's `(iss, client_id)` through the registered ClassCheck district mapping.

ClassCheck owns the school and guardian authorization decisions. A Nathan access token can carry app role hints and a `nathan_amr` value based on the actual sign-in. The verified-email UserInfo attribute and email sign-in method confer no administrative authority. Nathan management uses its own origin and passkey step-up.

## RP-initiated logout

Configure the web client with public subjects, `enableEndSession=true` and the stage's exact logout return from the table. Discovery advertises `end_session_endpoint` when an enabled, resource-linked client has that registration. Obtain a fresh ID token after enabling logout so the hint contains the Nathan session ID.

The ClassCheck server calls `POST /api/auth/oauth2/end-session` on the binding. Set `Content-Type: application/x-www-form-urlencoded`, forward the original same-origin `Origin` and Nathan browser cookies, and put `client_id`, `id_token_hint`, `post_logout_redirect_uri` and optional `state` in the body. Use each parameter once. Keep the ID token server-side. The return must match the registered URL byte-for-byte. State is limited to 2,048 UTF-16 code units and excludes control characters.

Nathan verifies the signed hint using its local signing keys and matches the client, subject and session ID to the live browser session. A signed ID token issued within the configured session lifetime may serve as a logout hint after its ordinary expiration. Success returns HTTP 200, `Cache-Control: no-store`, and JSON `{"url":"<registered return>"}` with any state encoded as a query parameter. Forward each Nathan `Set-Cookie` clearance separately. ClassCheck clears its local session and renders the return page. Rejected requests return an error without a success URL. A temporary storage error returns HTTP 503.

For first-party web sign-out, ClassCheck can continue its same-origin `POST /api/auth/sign-out`, revoke the applicable grant and expire its local session. Both forms of logout queue signed notifications for registered receivers of the ending session, including JWT-only grants. Hinted logout also confirms participation for its initiating RP. Each notification carries the affected session ID and the subject that RP received. Delivery starts after the session has been deleted. Apply migrations through `0026_legacy_erasure_deliveries.sql` before switching the standalone Worker. The transaction that deletes the Nathan session captures any last participating RP. Nathan checks its delivery queue every minute and retries transient failures with backoff. The receiver verifies the signature, stage issuer, client audience, event, expiry and replay ID, then revokes the matching ClassCheck sessions idempotently.

### Signed logout delivery

Each confidential web client receives an HTTPS POST to `/auth/backchannel-logout` on its own ClassCheck origin. The form field `logout_token` contains an EdDSA-signed `logout+jwt` for that client. The registered `backchannel_logout_session_required=false` also allows erasure to notify the client by subject. A session-bound web ID token includes the Nathan `sid`.

Nathan assigns one opaque `jti` per queued recipient event. The signed `toe` records when Nathan queued that event, in Unix seconds. Both values survive redelivery. Each attempt has a current `iat` and a 120-second `exp`. A receiver can acknowledge with HTTP 200 or 204 after it commits the revocation and replay receipt. The seven retry delays total 69,675 seconds before scheduler delays.

At the RP, scope the receipt to the verified issuer, web client and `jti`. A notification containing a `sid` identifies that session. A subject-only notification covers sessions for the verified subject established through the `toe` second. Honor the same cutoff while establishing a session when a notification arrives during its callback.

**Upgrading an existing pairwise client.** Earlier Workers could attempt a queued logout before recording the subject they sent. Before switching an existing issuer, check for pending deliveries with `attempts > 0`, `issued_subject IS NULL` and a pairwise client. Confirm the recipient's redirect sector and pairwise secret still match the first attempt. If either changed or its history is unknown, reconcile those deliveries with the RP using its original subject before resuming them. New deliveries persist their subject before the first POST.

## Changing a registered client

An administrator changes a client in Identity Studio ([studio-api.md](studio-api.md#client-lifecycle)). What the application sees:

| Change | Effect on the application |
| --- | --- |
| Redirect URIs replaced | Nathan refuses the old URIs at once. Every consent, refresh token and stored access token of the client ends, and so does any authorization code not yet redeemed. People sign in and consent again. JWT access tokens already issued stay valid until they expire, at most 900 seconds. |
| Secret rotated | The old secret is refused at once. Refresh tokens and consents are kept, so the application continues once it has the new secret. Studio shows the new secret once. |
| Sign-out settings | `enableEndSession` and the exact post-logout redirect URIs from [RP-initiated logout](#rp-initiated-logout) can be set in Studio. Obtain a fresh ID token afterwards, so that the hint carries the session ID. |
| Client deleted | Every token and consent of the client is deleted, and Nathan answers `invalid_client`. Remove its credentials from the application. |

Deploy the new redirect URI or secret to the application before the change where you can, or disable the client first: between the change and the deployment the application cannot complete a sign-in.
