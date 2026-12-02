# XNAT OpenID Authentication Plugin Changelog

Adds OpenID Connect (OIDC) authentication support to XNAT.

## <a name="2.0.0"></a>OpenID Authentication Plugin Version 2.0.x Release Notes
**BREAKING CHANGE:** 2.0.0 validates the ID token at login for every provider that has both `issuer` and `jwksUri` set. Before upgrading, check that each such provider signs its ID tokens with `RS256`, `RS384` or `RS512` and that their `iss` exactly matches the configured `issuer`, or logins through it will fail. If a provider's ID tokens carry a different `iss` from its access tokens, as Microsoft Entra's do when it issues v1 access tokens, set `openid.<providerId>.idToken.issuer` to the ID tokens' value. To keep the previous behaviour for a provider, set `openid.<providerId>.idToken.validate.enabled=false`.

2.0.0 is built against XNAT 1.10.1, as 1.6.0 was, so upgrading from 1.6.0 does not require upgrading XNAT.

### <a name="2.0.0"></a>Version 2.0.0

#### 2.0.0 - New Features
* The ID token received at interactive login is now validated: signature against `jwksUri`, `iss` against `issuer`, and expiry. This is on by default for providers with both properties set. Providers without them log a warning at startup and are not validated, unless `idToken.validate.enabled=true`, in which case XNAT fails to start. Controlled per provider by `openid.<providerId>.idToken.validate.enabled`.
    * `openid.<providerId>.idToken.issuer` sets the `iss` expected in ID tokens when it differs from the one in access tokens. Defaults to `issuer`.
* Added `openid.<providerId>.session.onInvalid` for the auto-login provider. Set to `reauth`, a page load carrying an XNAT session cookie XNAT no longer recognises (after the session lapsed, or XNAT restarted) signs in again through auto-login and returns to the requested page, instead of going through logout. A form submitted with a lapsed session returns to the form's page the same way; the submission itself is lost. Other requests with such a cookie don't go through logout either: a page script's request is sent to the login page and an API client gets a `401`. With a `logoutUri` that ends the SSO session, logout signed the user out of every application on the provider. With `reauth`, XNAT's idle timeout no longer signs a browser user out while the provider session is alive, and an open XNAT tab keeps that session active; see the README. Defaults to `logout`, the previous behaviour.
* Added an opt-in OAuth 2.0 Protected Resource Metadata document (RFC 9728) at `/.well-known/oauth-protected-resource`, so desktop tools can find the provider that issues tokens XNAT accepts and the client ID to use. It is answered for anonymous callers without a session. Configure with `openid.discovery.enabled`, `openid.discovery.provider` (a provider with `bearer.enabled=true`) and the other `openid.discovery.*` properties; the extension fields `xnat_clients`, `xnat_api_url` and `xnat_web_url` carry per-tool client IDs and the API and web URLs. While it is enabled, a `401` from the bearer path names the document in `WWW-Authenticate` (`resource_metadata`). See the README.

#### 2.0.0 - Fixes
* Auto-login only starts on a page load of the login page, top-level or in a frame, and its two-minute guard cookie is set when an attempt comes back without signing the user in rather than when it starts. A signed-out page script's request, which XNAT also sends to the login page, used to start auto-login and set the cookie, and so did one window's attempt while another's was still in flight; either way the user's next page load showed the login page instead of signing in.
* A user who follows a link into XNAT while signed out now lands on the requested page after signing in through OpenID, by auto-login or a "Sign in with ..." link, instead of on `Index.vm`. Starting the OpenID flow discarded the session that held the requested page.
* Token validation now tolerates a slow or briefly unreachable JWKS endpoint: fetches time out after 2 s to connect and 4 s to respond, are retried once, and fall back to the last fetched keys.
* Bearer tokens with a header `typ` of `at+jwt` (RFC 9068 access tokens) are accepted. A header `typ` may carry an optional `application/` prefix.
* A burst of bearer requests, such as a viewer fetching every image in a series, no longer exhausts XNAT's database connection pool. The bearer path loaded the caller's account on every request through `XdatUserAuthService.getUserDetailsByNameAndAuth`, which holds one pooled connection while it takes a second, so enough concurrent requests left every one waiting out the pool's 30-second timeout. Both paths now look up the mapping first and load the account after that lookup's transaction has ended. The bearer path also reuses a resolved account for 10 seconds per identity, and concurrent requests for the same identity share one load; the token is still validated on every request. A change to an account (disabled, locked, deleted, re-enabled, or its site roles) can take up to those 10 seconds to reach the bearer path, or longer if loading the account was slow. The authentication-success event and access-log entry are recorded when the account is loaded rather than on every request.
* A mapped account that XNAT fails to load (a database error, for example), or a mapping lookup that fails, is no longer treated as unmapped: the bearer path returns `503` instead of `403` "no XNAT account is mapped", and the interactive path fails the login instead of going on to link, create an account or offer the account-merge page. A mapping whose account has been removed is still treated as unmapped. On the bearer path, a `linkExisting` link that fails because XNAT could not read the source mapping or account, or save the new mapping, also returns `503` instead of `403`.
* An `Authorization` header may separate `Bearer` from the token with any mix of spaces and tabs. Only a space was recognized right after `Bearer`, so a header with a tab there was handled as if it carried no bearer token.

## <a name="1.6.0"></a>OpenID Authentication Plugin Version 1.6.x Release Notes

### <a name="1.6.0"></a>Version 1.6.0

#### 1.6.0 - New Features
* Added optional, configurable claim-validation gates for token authorization:
    * **Audience (`aud`) gate** — rejects a token whose audience does not contain one of the configured accepted audiences (`openid.<providerId>.audCheck.acceptedAudiences`).
    * **Role gate** — rejects a token that carries none of the configured required roles (any-of), read from a configurable nested claim path such as `resource_access.<client>.roles` (`openid.<providerId>.roleCheck.rolePath` and `roleCheck.requiredRoles`).
    * Both gates are opt-in (default off). Every gate property — including the enable toggles — can be set once per provider (e.g. `openid.<providerId>.audCheck.enabled`) to apply to all paths, or scoped to a single path (e.g. `openid.<providerId>.idToken.audCheck.enabled`, `openid.<providerId>.bearer.roleCheck.rolePath`), where the path-scoped value overrides the shared one. Wired into the interactive ID-token path; the path-agnostic gate infrastructure is ready for the upcoming bearer-token path. See the README for full configuration details.
* Added an opt-in **bearer-token authentication** path: REST requests presenting `Authorization: Bearer <jwt>` (an access token minted by the provider) are authenticated directly.
    * The token is fully validated — RSA signature against the provider's JWKS, plus `iss` and `exp` — since it arrives from an untrusted client. Configure `openid.<providerId>.bearer.enabled`, `openid.<providerId>.issuer`, and `openid.<providerId>.jwksUri`.
    * Invalid/expired/wrong-issuer tokens return **401**; a valid token that fails a `bearer.*` claim gate, has an email domain off the whitelist, maps to no XNAT account (with auto-create off), or hits a disabled/unverified/locked account returns **403**.
    * The bearer path enforces the **same account policy as interactive login**: the email-domain whitelist (`shouldFilterEmailDomains`/`allowedEmailDomains`) and the site's email-verification requirement now apply to bearer callers too (shared with the interactive path via `OpenIdAccountPolicy`).
    * The **audience (`aud`) gate is on by default** for the bearer path (`openid.<providerId>.bearer.audCheck.enabled` defaults to `true`; the interactive path stays off by default), since on an untrusted token `aud` is the confinement boundary against cross-client replay. Configure `openid.<providerId>.audCheck.acceptedAudiences` or every bearer token is rejected with 403 (fail-closed; logged at startup). Set `bearer.audCheck.enabled=false` to opt out.
    * Successful bearer authentications publish a Spring Security authentication-success event and write an XNAT `AccessLogger` audit entry, matching the interactive path.
    * The path is stateless and short-circuits when the request is already authenticated. Auto-create honors `openid.<providerId>.bearer.forceUserCreate`, falling back to `openid.<providerId>.forceUserCreate`.
    * Statelessness is enforced on two fronts: the authentication token is `@Transient` so Spring's `SecurityContextPersistenceFilter` does not persist it, and the successful request is continued behind a wrapper that prevents downstream filters (e.g. XNAT's `XnatExpiredPasswordFilter`, which calls `request.getSession()` unconditionally) from making the container create a session — so no `JSESSIONID` cookie is emitted.
* Added an opt-in **account-linking** policy (`openid.<providerId>.linkExisting.enabled`): on a mapping miss, the identity is attached to the XNAT account that another provider's mapping already names, instead of being refused or given a second, permissionless account.
    * `openid.<providerId>.linkExisting.sourceProvider` is required and names the provider whose accounts already exist. There is no fallback to "any mapping with this name."
    * Matching is on the value each provider's `usernamePattern` resolves to, compared against the source provider's `auth_user`. The comparison is case-sensitive.
    * Applies to both the interactive and bearer paths, configured once per provider or scoped per path like the claim gates. Off by default; never creates accounts; grants nothing — the linked account's project membership is unchanged.
    * Both the account holder and the site administrator are emailed when a link is made, off the authentication path.
    * Configurations that cannot match — either side keyed on `[providerId]` or `[sub]`, or a source provider that is not configured — are reported at startup.
* `usernamePattern` can now name a claim by URI, e.g. `[https://example.org/upn]`. Providers that namespace custom claims (Auth0 among them) emit them under names the previous placeholder syntax — letters, digits and underscore only — could not express.

* Added opt-in **auto-login** (`openid.<providerId>.autoLogin`): an unauthenticated visitor to the login page is sent straight into this provider's flow using OIDC `prompt=none`, skipping the "Sign in with ..." button. A visitor who already has a session at the provider lands in XNAT; otherwise the provider reports that interaction is required and the normal login page is shown.
    * An attempt sets a one-shot guard cookie (2 minutes) so a signed-out visitor is not caught in a redirect loop; once it expires a later visit tries again, which also picks up someone who has since signed in at the provider.
    * Only anonymous visitors are redirected, and the provider must support `prompt=none`.
    * Only one provider may enable it. If more than one does, the first is used and a warning is logged. Other providers' sign-in links still appear whenever the automatic attempt does not sign the visitor straight in, so this suits a deployment with a single primary identity provider.
* Added **unified logout** (`openid.<providerId>.logoutUri`), meaningful only alongside `autoLogin`: without it, logging out of XNAT would be undone by the next automatic `prompt=none` request while the provider session is still live.
    * **Set** — the plugin performs [OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) against the provider's end-session endpoint, sending `post_logout_redirect_uri`, plus `id_token_hint` and `client_id` where available, then returns to the XNAT login page. Register XNAT's login URL as an allowed post-logout redirect on the client. The id_token is held server-side and stored only when `logoutUri` is set; per the spec the hint does travel in the redirect URL, so it reaches browser history and provider logs.
    * **Unset** — there is no end-session endpoint to redirect to, so logout instead sets a session cookie that keeps auto-login off until the browser closes or the user signs in explicitly.
    * Behind an edge proxy that already brokers OIDC (e.g. oauth2-proxy), point this at the proxy's sign-out endpoint so the proxy's own session is cleared and the provider's end-session is chained.
    * An idle XNAT timeout is routed through XNAT's logout for browser requests, so it behaves like clicking Logout; a non-interactive request carrying only a stale session cookie gets a 401 rather than a login redirect. A timeout has no `id_token_hint` (the token expired with the session), so a provider end-session endpoint that requires one shows a "Do you want to log out?" page an idle user never answers -- XNAT's session ends but the SSO session lingers. A proxy-style sign-out URL needs no hint and clears it fully.

#### 1.6.0 - Fixes
* Account creation now refuses when a provider's `usernamePattern` resolves to a login an XNAT account already holds and no mapping links the two. Previously this reached `Users.save`, which takes its update branch for an existing login and discards the new mapping, so the sign-in appeared to succeed while silently modifying an unrelated account. **This changes behaviour for existing deployments** that have a colliding `usernamePattern` and `forceUserCreate` on: those logins used to go through and now fail, with the collision named in the log. Configure `linkExisting.sourceProvider` to attach deliberately, or change the pattern so it stops colliding.


## <a name="1.5.0"></a>OpenID Authentication Plugin Version 1.5.x Release Notes
**BREAKING CHANGE:** 1.5.0 is compiled in Java21 and has dependency updates that require XNAT 1.10.0. 

### <a name="1.5.0"></a>Version 1.5.0

#### 1.5.0 - Fixes
* [PLUGINS-274](https://radiologics.atlassian.net/browse/PLUGINS-274) Enable usage of longer keys via custom-state generator 
* [PLUGINS-293](https://radiologics.atlassian.net/browse/PLUGINS-293) Fix startup failure when no OpenID providers are specified 


## <a name="1.4.0"></a>OpenID Authentication Plugin Version 1.4.x Release Notes
**BREAKING CHANGE:** 1.4.0 removes duplicative properties `userAutoEnabled` and `userAutoVerified`. Before installing 1.4.0, make sure you have set `auto.enabled` and `auto.verified` appropriately. 
If you have `forceUserCreate=true`, you might need to change them to match the values in `userAutoEnabled` and `userAutoVerified`. If you have `forceUserCreate=false`, you probably already needed to set
`auto.enabled` and `auto.verified` per your desired configuration.

### <a name="1.4.1"></a>Version: 1.4.1

#### 1.4.1 - Fixes
* [PLUGINS-265](https://radiologics.atlassian.net/browse/PLUGINS-265)
    * Fixed issue where newly created users were locked out on first login if `auto.enabled: true`
    * Exceptions during user creation are no longer swallowed
* [PLUGINS-263](https://radiologics.atlassian.net/browse/PLUGINS-263)
    * Improved logging and error handling for invalid `usernamePattern` configuration
    * OIDC authentication errors now take users to the login page with an OIDC-specific error message instead of a stuck "Refreshing data type cache" modal
* [PLUGINS-266](https://radiologics.atlassian.net/browse/PLUGINS-266) Fixed issue where newly created users got a confusing message and no verification email on first login when `auto.verified: false`

### <a name="1.4.0"></a>Version: 1.4.0

#### 1.4.0 - New Features
* [PLUGINS-221](https://radiologics.atlassian.net/browse/PLUGINS-221) Added support for encrypted ID tokens
	* Added API endpoints
		* Privacy Policy: `/xapi/openid/legal/privacy-policy`
		* Terms of Service: `/xapi/openid/legal/terms-of-service`
		* JWKS: `/xapi/openid/.well-known/jwks.json`
	* Caveats:
		* Only RSA-based encryption algorithms are supported
* [PLUGINS-249](https://radiologics.atlassian.net/browse/PLUGINS-249) ID token encryption works in multi-node deployments

#### 1.4.0 - General Improvements
* [PLUGINS-216](https://radiologics.atlassian.net/browse/PLUGINS-216) Added username sanitization when auto-creating user accounts for new XNAT users
* [PLUGINS-251](https://radiologics.atlassian.net/browse/PLUGINS-251) Removed duplicative properties `userAutoEnabled` and `userAutoVerified` in favor of `auto.enabled` and `auto.verified`, which are expected from all authentication providers in XNAT

#### 1.4.0 - Fixes
* [PLUGINS-250](https://radiologics.atlassian.net/browse/PLUGINS-250) Fixed UX issue where setting `forceUserCreate=true` but `userAutoEnabled=false` sent the user to `InactiveAccount.vm` and did not send new user notification email 
* [PLUGINS-188](https://radiologics.atlassian.net/browse/PLUGINS-188) Fixed unit test error caused by mismatched provider ID

## Note

Versions prior to 1.4.0 were not tracked with this changelog. You will need to visit JIRA or the Bitbucket commit history for details.
