# ADR 0001: Sync XNAT site roles from token claims

**Date:** 2026-11
**Status:** Proposed
**Implemented by:** [NrgXnat/openid-auth-plugin#35](https://github.com/NrgXnat/openid-auth-plugin/pull/35)

## Context

Without role sync, an OpenID user's XNAT site roles, such as `Administrator`, `Privileged` or `CustomFormManager`, can only be set in XNAT itself. An organization that manages access at its identity provider, such as Keycloak or Entra ID (the *provider* from here on), through a group or role there (a *provider role*), must repeat every change in XNAT by hand. Otherwise XNAT's site roles drift from the provider unnoticed: losing a provider role removes nothing in XNAT. This ADR decides *role sync*: keeping chosen XNAT site roles in step with the provider at each OpenID sign-in.

The plugin signs users in on two *sign-in paths*, named `idToken` and `bearer` in its settings and logs:
- the **browser path**: an interactive OpenID sign-in, after which the plugin holds the user's ID token;
- the **API path**: each API request carries an access token as `Authorization: Bearer`, and is a sign-in of its own.

Identity providers differ in three ways that matter here:
- **The claim's name.** Keycloak puts client roles in `resource_access.<client>.roles` by default. Entra uses `roles` for app roles. Cognito uses `cognito:groups`. Auth0 adds roles through a custom claim that an Action sets.
- **Which token carries it.** Keycloak's default role claims are in the access token only. Okta's org authorization server can put groups only in the ID token.
- **Whether it is there at all.** Keycloak leaves `resource_access.<client>` out when the user has none of that client's roles. Entra leaves `groups` out of the token when a user is in more than 200 groups, and points to Microsoft Graph instead (its "groups overage").

So the plugin can't assume a claim's name, that the ID token and the access token carry the same claims, or that the claim is there at all.

The plugin already reads one role claim: the role gate (`roleCheck`, 1.6.0) refuses a sign-in whose token holds none of the required token roles at `roleCheck.rolePath`, and changes nothing in XNAT. Role sync has to sit alongside it.

Constraints:
- Role sync must not be locked in to one provider, such as Keycloak or Entra ID.
- It must protect XNAT: never grant an XNAT site role that XNAT doesn't define, never take an XNAT site role from XNAT's protected accounts (its primary administrator and its received-file user).
- A configuration mistake, or a change in what the provider sends, must not remove XNAT site roles from many users at once.
- By default, a failed change to an XNAT site role must not stop the user signing in.
- Every change, failure or configuration mistake must be logged at a level that matches how much it matters, and appear in `openid.log` by default.
- An organization must be able to use role sync and the role gate together, or either one alone.
- On the API path every request is a sign-in, so role sync's cost per sign-in must stay small.
- Role sync must work on an XNAT that runs several nodes, with no state shared between them.
- Organizations that don't turn it on must see no change.

## Decision

### D1. Boundary: what role sync is

**Role sync keeps the XNAT site roles an organization maps in step with the provider, for sign-ins through OpenID only.** At each OpenID sign-in, it reads the user's token and, for each mapped XNAT site role, decides **add**, **remove** or **leave alone** (D3).

It runs on both sign-in paths, only after the token has passed that path's checks (signature, issuer and expiry; the audience, role and type gates; the account checks):
- browser path: from the ID token, once per sign-in;
- API path: from the access token, on every request.

Role sync is:
- **stateless**: each decision uses only the current token's claims and the user's current XNAT site roles, nothing stored earlier;
- **token-only**: no userinfo, no directory, no call to the provider;
- **off by default**.

Role sync is not:
- **run for other sign-ins**: a sign-in with a local password, an alias token or LDAP never runs it, and leaves the user's XNAT site roles as they are (L2);
- **XNAT project access or XNAT group membership**: it manages XNAT site roles only, and only those a mapping names;
- **account lifecycle**: it never creates, disables or deletes an account.

Role sync **trusts the provider**: whoever can set a mapped claim there controls the mapped XNAT site roles, `Administrator` included.

**Security note:** map only claims whose values are set by people the organization trusts to grant those XNAT site roles. A claim a user can edit, such as a profile field, lets that user give themselves the XNAT site role; a group whose owner can add members makes that owner a grantor of the XNAT site role.

Role sync caps neither the number of mappings nor the number of token roles. It reads each claim once per sign-in, so its work grows with the mappings plus the claim's values, not their product.

Changes are made as XNAT's primary administrator (`primaryAdminUsername`): only an administrator can change XNAT site roles, XNAT's own code acts as this account for system actions, and role sync never removes its XNAT site roles (D8). If that account is missing or isn't an administrator, every change fails: a failed add is warned about, and a failed removal is warned about or, with `refuseSignInOnUnconfirmedRemoval` on (D11), refuses the sign-in. Startup warns about it whenever role sync is on. After its changes, role sync reloads the user so the current request sees them; if the reload fails, the request keeps the old XNAT site roles, and the next sign-in sees the new ones.

### D2. The mapping model

Settings:
- `openid.<provider>.roleSync.enabled`: on only for `true`, in any case. `false` or blank leaves role sync off; any other value leaves it off, with a startup warning.
- `openid.<provider>.roleSync.mappings`: comma-separated `<claim path>:<token role>=<XNAT site role>` entries. Each entry is one **mapping**, with one token role. The **token role** is the value a mapping looks for in the claim. In `resource_access.xnat.roles:xnat-admin=Administrator`, a token holding `xnat-admin` at `resource_access.xnat.roles` gets `Administrator`. An entry that can't be read is ignored, with a startup warning, and the other entries still apply.
- `openid.<provider>.roleSync.refuseSignInOnUnconfirmedRemoval` (D11).

`<provider>` is the provider's ID in the plugin's settings. One identity provider can be set up under several IDs; D10 and the logs count IDs, not identity providers.

Each setting can be set for one sign-in path (`idToken.` or `bearer.` before `roleSync`); a sign-in path's own value, unless blank, replaces the shared one.

How mappings work:
- A claim path names the claim that holds the token roles. It can be a top-level claim, such as `groups`, or a nested one, with a dot between levels: `resource_access.xnat.roles` is the `roles` claim inside `xnat` inside `resource_access`. Which to use depends on where the provider puts the token roles.
- Quoting: a claim name holding `,` `:` or `.` is wrapped in double quotes, such as `"cognito:groups"` or a URL-named claim. An `=` in a claim name needs no quotes, because an entry is cut at its last `=`. A token role or XNAT site role needs quotes only when it holds `,` or `=`, such as an LDAP distinguished name. No name can contain `"`.
- Mappings are many-to-many. Several mappings may name one XNAT site role, which is wanted if any of them matches (OR; there is no AND). One token role may map to several XNAT site roles.
- Only XNAT site roles named in a mapping are managed.

Examples:

| Entry | Claim | Token role | XNAT site role | Why |
|---|---|---|---|---|
| `groups:xnat-admins=Administrator` | `groups` | `xnat-admins` | `Administrator` | top-level claim |
| `resource_access.xnat.roles:xnat-admin=Administrator` | `roles` inside `xnat` inside `resource_access` | `xnat-admin` | `Administrator` | nested claim |
| `"cognito:groups":admins=Administrator` | `cognito:groups` | `admins` | `Administrator` | the claim name holds `:`, so it is quoted |
| `"https://myapp.example.com/roles":admin=Privileged` | `https://myapp.example.com/roles` | `admin` | `Privileged` | a URL-named claim holds `:` and `.`, so it is quoted |
| `groups:"cn=admins,ou=groups,dc=example,dc=org"=Administrator` | `groups` | `cn=admins,ou=groups,dc=example,dc=org` | `Administrator` | the token role holds `,` and `=`, so it is quoted |

### D3. The decision rule

Each mapping reads its claim as one of four results:
- **match**: the claim's values include the mapping's token role;
- **no match**: the claim is a list or a string that doesn't hold the token role. An empty list `[]`, an empty string `""` and a string of only whitespace are no match too: the provider says the user has no token roles in this claim;
- **absent**: the claim, or a name along its path, is missing from the token, or its value is `null`: the provider gave no answer;
- **unusable**: the claim path can't be followed through the token, or it leads to a value that can't hold token roles (an object, a number or a boolean). This is usually a mistake in the mapping, or a change in what the provider sends.

For each managed XNAT site role:
- any match → **add**;
- otherwise any no match → **remove**;
- otherwise, every mapping absent or unusable → **leave alone**.

A claim value matches a token role only if the two are the same text, character for character: matching is case-sensitive, with no wildcards or patterns. XNAT site role names are compared the same way: a user holding `administrator` doesn't hold `Administrator`.

### D4. A string claim is split on whitespace

A string claim is split on whitespace, and a list's items are not split. This is the rule the role gate (`roleCheck`, 1.6.0) introduced. Role sync uses the same code, so both read a claim the same way, as pairing them on one claim (D6) needs. Any future change to how a claim is read must change both together. A list item that isn't a string is compared as its text, with a warning: a number or boolean as written, while an object or a list never matches. A `null` item is skipped.

| Claim | Values read |
|---|---|
| `"xnat-access xnat-admin"` | `xnat-access`, `xnat-admin` |
| `["xnat-access", "xnat-admin"]` | `xnat-access`, `xnat-admin` |
| `["XNAT Admins"]` | `XNAT Admins` |
| `"XNAT Admins"` | `XNAT`, `Admins` |

So a token role that holds a space, such as `XNAT Admins`, matches only a list item, never a string claim. A provider that sends such a token role as a string makes the mapping a no match, and the XNAT site role is removed; the provider must send it in a list.

### D5. Role sync can remove a mapped XNAT site role that was granted by hand

XNAT's role API gives role sync the names of a user's XNAT site roles only, not how each was granted, and role sync is stateless (D1). So role sync can't tell an XNAT site role it granted from one an XNAT administrator granted by hand. Either is removed at the user's next sign-in if their token carries the claim without the mapped token role, including XNAT site roles held before role sync was turned on.

### D6. An XNAT site role is left alone when none of its claims is in the token

An XNAT site role is left alone only when every claim mapped to it is absent or unusable. So a token without the claim, such as one issued to another client, removes no XNAT site role, and neither does a mistyped claim path.

When an XNAT site role is mapped from several claims on one sign-in path, a token that carries only some of them is decided by the ones it carries. Startup notes such a mapping at INFO (D9). Such a mapping is safe when every token on that sign-in path carries all its claims; otherwise, map each XNAT site role from one claim per sign-in path, so a token missing one claim can't remove it.

Pairing role sync with the role gate on the same claim path makes removal dependable when the provider leaves the claim out: the role gate refuses such a token before role sync sees it. A refused user keeps their XNAT site roles (L2).

### D7. The role gate and role sync stay independent

The role gate decides **who may sign in**; role sync decides **which XNAT site roles they hold**. Each has its own settings, and neither requires the other.

When both are on, the role gate runs first. A token it refuses never reaches role sync. This order makes the pairing in D6 work, and causes limits L2 and L3.

### D8. Protecting XNAT

- Role sync manages only the XNAT site roles XNAT defines. A mapped XNAT site role that XNAT doesn't define, such as a misspelt name, is ignored: never added or removed. Startup warns about it.
- If XNAT can't list its defined site roles, role sync changes no XNAT site role until it can, and warns.
- No XNAT site role is ever removed from XNAT's protected accounts: its primary administrator (`primaryAdminUsername`) and its received-file user (`receivedFileUser`). Keeping an XNAT site role on a protected account is by design, so it is noted at INFO, per user and XNAT site role (D9). If role sync can't tell whether an account is protected, it keeps the XNAT site role and warns.
- A failed add or remove is logged as a warning, and the sign-in goes ahead, unless `refuseSignInOnUnconfirmedRemoval` refuses it (D11). An add that XNAT's database refuses as a duplicate isn't a failure: the user already holds the XNAT site role, added at the same time, most likely by another request. Role sync notes it at INFO, per user and XNAT site role (D9).
- If XNAT can't read the user's current XNAT site roles, the sign-in fails, and role sync logs an error. XNAT reads the same XNAT site roles to finish any sign-in, so it would fail without role sync too.

### D9. Logging

Role sync logs every decision it makes. Changes, failures, and every reason for leaving a mapped XNAT site role unchanged are logged at INFO or above, so they show at the default log level, except the routine outcomes under Levels.

**What is logged at INFO or above**
- **At startup:** what each sign-in path manages, as its parsed mappings; every mistake in its settings, naming the setting to fix; each XNAT site role mapped from more than one claim on one sign-in path (D6), as a note; role sync on the browser path of a provider whose ID tokens aren't validated, as a warning; the primary administrator account missing or not an administrator, as a warning (D1); each XNAT site role mapped by more than one provider (D10); and whether `refuseSignInOnUnconfirmedRemoval` is on, with a warning when the primary administrator account isn't enabled and verified (D11).
- **At sign-in:** each change and why; each failure; each change XNAT reports it didn't make; each XNAT site role kept on a protected account; each XNAT site role left alone because every claim mapped to it is absent or unusable; each mapping whose claim is unusable or holds an item that isn't a string, as a warning; and each change to an XNAT site role shared with another provider on a linked account (D10).

**Levels**
- A failure that fails the sign-in is an error: XNAT can't read the user's XNAT site roles, or `refuseSignInOnUnconfirmedRemoval` refuses the sign-in (D11). So is letting XNAT's last administrator in with `Administrator` (D11).
- Any other failure is a warning.
- Routine outcomes go to DEBUG: an XNAT site role already as it should be, and an XNAT site role that XNAT doesn't define, which startup has already warned about. This keeps the log quiet when nothing needs to change.

**Repeats**
- A message that would repeat at every sign-in is written at its level the first time, then at DEBUG, and again at its level at most every 10 minutes while it continues, with the number of repeats. This applies to every level.
- Changes and startup lines are always logged.
- Repeats are counted per problem, not per error text: a failed add or removal per user and XNAT site role; an unusable claim per mapping; a refusal per user, or per provider and sign-in path when XNAT's configuration is the cause; the user's XNAT site roles that can't be read, per provider and sign-in path.
- Counts are kept per XNAT node, provider and sign-in path, in memory until XNAT restarts.
- No line says a problem is resolved; its repeats stop.

**Content**
- Each warning or error says what is wrong, what role sync did about it, and, where the organization can fix it, what to change.
- No log line holds the token or its claim values.

### D10. Several providers may map the same XNAT site role

Providers mapping the same XNAT site role conflict only on an account that signs in through more than one of them, and only when their tokens disagree: each sign-in then reverses the other's change. Accounts that each use one provider, such as two institutions sharing one XNAT, never conflict. An account is *linked* to a provider when XNAT holds an OpenID sign-in record for it under that provider's ID, made when it first signs in through that provider. Role sync allows the shared XNAT site role and makes the conflict visible:
- **At startup**, an INFO line names each XNAT site role mapped by more than one provider, and says that on an account linked to several of them, they must agree.
- **When role sync changes such an XNAT site role** on an account that is also linked to another provider mapping it, it logs a WARN per user and XNAT site role (D9), naming the other providers.

Role sync looks up an account's other providers only after it changes a shared XNAT site role, so sign-ins that change nothing cost nothing extra. If the lookup fails, the change stands, and role sync warns that it couldn't check the account's other providers, giving the cause.

### D11. Refuse sign-in on unconfirmed removal (experimental, opt-in)

With `openid.<provider>.roleSync.refuseSignInOnUnconfirmedRemoval=true` (default `false`), an OpenID sign-in is refused when role sync can't confirm a removal that the token calls for. After its changes, role sync reads the user's XNAT site roles again, only when a removal was due, and refuses if one the token says to remove is still held, or if it can't tell.

It is **experimental** and off by default, because it can block users who should get in: one fault in XNAT, such as a broken primary administrator account, refuses every user whose token calls for a removal until it is fixed. A refused user is refused again at each sign-in, and gets in once the removal is confirmed.

**Refused**, with the setting on:
- XNAT fails to remove the XNAT site role: a database error, or the primary administrator account missing or not an administrator;
- XNAT reports the removal done, or reports it had nothing to remove, but the user still holds the XNAT site role: for example, XNAT holds it in both of its role stores, or a request with an older token adds it back at the same time (L1, L8);
- role sync can't confirm: reloading the user or reading their XNAT site roles fails, the protected-account check fails, XNAT's defined roles can't be read or XNAT lists none, or the check for XNAT's last administrator (below) fails.

**Never refused**, even with the setting on:
- a failed add: it only leaves less access;
- a protected account (D8): it keeps its XNAT site roles by design;
- XNAT's last enabled, verified administrator, when XNAT declines to remove their `Administrator`: refusing the sign-in would lock out the last administrator. Role sync checks this as XNAT does, lets the user in with the XNAT site role, and logs an error. This holds only when XNAT was asked to remove it; otherwise the sign-in is refused;
- an XNAT site role XNAT doesn't define (D8), or an absent or unusable claim (D6): no removal is required.

Adds the token asks for are still made before a sign-in is refused. The setting closes the OpenID route only: a refused user keeps the XNAT site role in XNAT, usable through an open session, alias tokens and local passwords (L2).

On a refusal:
- the browser path shows the sign-in page with "Sign-in refused: your XNAT roles could not be updated. Contact your administrator.";
- the API path answers 500 when the cause is XNAT's configuration (the primary administrator account, or XNAT's role definitions) and 503 otherwise; never 403, since the token is valid. The response names neither the XNAT site role nor the cause;
- role sync logs an error naming the user, the XNAT site roles and the cause (D9). It is the only line at WARN or above for that cause: the failed removal behind it is logged at DEBUG.

Startup says when the setting is on, and warns when the primary administrator account isn't enabled and verified, or can't be checked, since XNAT may then refuse to remove `Administrator` from its last administrator. If no administrator can get in to fix a refusal, set the setting to `false` in the properties file and restart XNAT.

## Alternatives Considered

| Alternative | Outcome |
|---|---|
| **Grant-only mode** (never remove) | Rejected: it gives up removal, which is the reason for role sync |
| **`removeWhenAbsent` per XNAT site role** (treat an absent claim as "no token roles") | Rejected. A claim can be absent for reasons unrelated to the user's token roles: a token from another client, a claim the provider puts in only one of the two tokens, too many groups, or a mistake in the claim path. Each would remove the XNAT site role from many users at once. With the role gate on the same claim, such a token is refused instead of demoting the user (D6) |
| **Decide XNAT site roles from the token at each request, storing none in XNAT** | Rejected: XNAT checks a user's site roles by username in its own role tables, not from the request's credentials, so this would mean changing XNAT itself, not a plugin. Sign-ins without a token, such as alias tokens and local passwords, would have nothing to decide from |
| **Read provider roles from userinfo or a directory** | Rejected. Userinfo: the API path would need a call to the provider on every request; without that call, the two sign-in paths would read provider roles from different sources. A directory: the plugin has no connection to one |
| **Treat a string claim as one value** | Rejected: the role gate splits strings, and when role sync and the role gate read the same claim, they must read it the same way (D4) |
| **Make role sync require the role gate** | Rejected: an organization must be able to use either one alone (Constraints, D7) |
| **Allow role sync on only one provider** | Rejected as too strict: providers managing different XNAT site roles never conflict |
| **Restrict or special-case an XNAT site role mapped by several providers**: warn at startup, ignore it, pick one provider per XNAT site role, or skip removal on an account linked to another provider | Rejected: setups where each account signs in through one provider never conflict, and a special case would complicate the decision rule. D10 notes shared XNAT site roles at startup and warns only when a change hits a linked account |
| **Warn when one provider maps several token roles to one XNAT site role** | Rejected: they combine as OR and can't conflict, so a warning would point to nothing to fix |
| **Warn when the browser and API paths map one XNAT site role differently** | Rejected: different mappings on the two sign-in paths can be intended, for example when each path's token carries the token role in a different claim, and startup can't tell whether two different claims carry the same fact at the provider. Change lines name the provider and sign-in path, so the disagreeing tokens can be found |
| **Remove a mapped XNAT site role that XNAT doesn't define, though never add it** | Rejected, to keep one simple rule: role sync acts only on XNAT site roles XNAT defines. The cleanup it would bring (XNAT site roles added by earlier builds) can be done by hand |
| **Do nothing on the browser path when ID tokens aren't validated** | Rejected: a provider whose ID tokens aren't validated could not use role sync on the browser path. Startup warns instead (L4) |
| **Skip role sync when the user's XNAT site roles can't be read** | Rejected: XNAT reads the same XNAT site roles to finish the sign-in, so the sign-in would still fail |
| **One shared `rolePath` for role sync and the role gate, with a short `<token role>=<XNAT site role>` entry that reads it** | Rejected: the full entry would still be needed to map several claims, so the mapping setting would accept two forms for good. An organization using both features sets the claim path in both |
| **A waiting period before an XNAT site role can change again, after it changes back and forth** | Rejected: it keeps an XNAT site role the latest token contradicts, a removed `Administrator` included, and needs per-user state shared across XNAT nodes. The fix is to make the tokens agree |
| **A lock per user, so parallel requests make a change once** | Rejected: on the API path every request is a sign-in, so a user's parallel requests would wait on each other, and an organization with several XNAT nodes would need a lock they share. It would save only repeated log lines and audit entries (L8); when tokens disagree, the last change still wins |
| **Refuse the sign-in on every failed change**, adds included, and on by default | Rejected: a failed add only leaves less access, so refusing gains nothing; and refusing by default would turn any XNAT fault into an outage for the users it touches. D11 refuses only an unconfirmed removal, and only when an organization opts in |
| **Log a repeated problem every time, or once until XNAT restarts** | Rejected: every time floods the log on the API path; once hides a problem that keeps happening |
| **A line saying a problem is resolved** | Rejected: it needs a success check wherever a problem can end; the repeats stopping shows it |
| **Pattern, prefix or case-insensitive matching** | Rejected: exact matching keeps every grant explainable |
| **Manage XNAT project roles or XNAT groups** | Out of scope |
| **On a token the role gate refuses, remove the mapped XNAT site roles before refusing** | **Deferred.** It would close the offboarding gap (L2), but it changes what a refused sign-in does, and a misconfigured role gate would remove `Administrator` from every administrator |

## Consequences

### Gains
- An organization that manages access at its provider can make the provider the source of truth for chosen XNAT site roles, through configuration only, with any provider whose tokens carry the token roles as a list or string claim. Only Keycloak has been tested live.
- XNAT is never given an XNAT site role it doesn't define. XNAT's protected accounts never lose an XNAT site role through role sync, and by default a failed change never blocks a sign-in.
- An organization that prefers a refused sign-in to a stale XNAT site role can opt in to refusing sign-ins whose removals aren't confirmed (D11).
- Organizations that set no role sync setting see no change, no log output and no database work.

### Limits accepted
Limits and follow-ups share one scale of levels:
- **High:** access the organization didn't intend, which lasts until someone acts.
- **Medium:** a wrong, late or unstable result, or one that is hard to trace, which the organization can see and fix.
- **Low:** noise, intended behavior, or a narrow setup.

Most serious first:
- **L1. High. Old tokens.** On the API path, an access token issued before the provider role was removed adds the XNAT site role back each time it is used, until it expires. The XNAT site role then stays in XNAT until a newer token without the token role is used. The browser path isn't affected: role sync runs there only at sign-in, on an ID token the plugin receives from the provider's token endpoint, so an older token can't be presented to it.
- **L2. High. Role sync acts only at an OpenID sign-in.** A change at the provider reaches XNAT at the user's next OpenID sign-in. Until then, and for good for a user the role gate refuses or who can't get a token, their XNAT site roles stay, usable through an open session, alias tokens and local passwords. Full offboarding means disabling the account. Removing its XNAT site roles by hand can be undone by an older token while it is still valid (L1).
- **L3. High. Mapping the role gate's only required token role makes removal impossible on that sign-in path.** If the mapped token role is the role gate's only required token role, every token that reaches role sync carries it, so the mapped XNAT site role can only be added. A user who loses that token role is refused by the role gate instead, and keeps the XNAT site role.
- **L4. High. Unvalidated ID tokens.** If a provider's ID tokens aren't validated (validation turned off, `issuer` or `jwksUri` missing, or `jwksUri` malformed), role sync on the browser path acts on claims whose signature, issuer and expiry weren't checked. The token still comes straight from the provider's token endpoint. Role sync goes ahead, and startup warns.
- **L5. High. A failed removal leaves the XNAT site role in place.** The sign-in goes ahead with the XNAT site role, and role sync tries the removal again at the next sign-in. A removal that keeps failing keeps being warned about (D9), until an XNAT administrator removes the XNAT site role by hand. Refusing sign-in on unconfirmed removal (D11) narrows this for OpenID sign-ins: the sign-in is refused instead, except for XNAT's last administrator.
- **L6. Medium. Tokens that disagree change an XNAT site role back and forth when they are used in turn**, writing audit and role-table rows at each change. Examples: two providers, two clients, or the browser and API paths mapping different facts. Nothing limits how often this happens.
- **L7. Low. Provider token shapes matter.** Only a list or a string holds token roles. No provider tested or documented here needs another shape; if one does, reading it can be added then, in the one place role sync reads a claim's values. Until then, the organization's job is to make the provider's tokens fit D3 and D4:
  - a claim with one value sent as a string is split (D4);
  - a list whose items are objects, such as `[{"name": "admins"}]`, never matches, and the XNAT site role is removed;
  - Entra's groups overage, past 200 groups, makes `groups` absent.
- **L8. Low. Parallel requests for one user can each make the same change.** Role sync takes no lock, so several API requests arriving at once for one user each see the same XNAT site roles and each act.
  - **When the requests agree**, the user ends with the right XNAT site roles, but with extra log lines and audit entries:
    - adding: one request succeeds; for the others XNAT's database refuses the duplicate, and XNAT logs an error in its own logs, not `openid.log`; role sync logs that the XNAT site role was already added (D8);
    - removing: each request logs the removal and writes its own audit entry.
  - **When they disagree**, for example an old token and a new one (L1), the change that lands last wins. The end state can't be predicted until the next request.
- **L9. Low. The role gate can't read a claim name that contains a dot**, such as a URL-named claim, because its `rolePath` can't be quoted. Role sync can map such a claim, but it can't be paired with the role gate (D6).

### Follow-ups
Left open by this decision, each for a separate change, most urgent first. A follow-up that closes a limit takes that limit's level:
- **F1. High.** A way to stop an access token issued before a provider role was removed from adding the XNAT site role back on the API path (L1). No approach has been chosen.
- **F2. Medium.** Whether role sync should write its own entry in XNAT's audit trail, next to XNAT's own, saying the change came from role sync and naming the provider and sign-in path. XNAT's own entry names only the primary administrator, and can't be given a reason. The cost is two audit entries per change.
- **F3. Medium.** The requesting client (`azp`) in change lines, to show which client causes a back-and-forth change (L6).
- **F4. Low.** The role gate reads claim paths the same way as role sync, quotes included (L9). The claim-path parsing moves to code both share. This changes the released role gate only for a `rolePath` containing `"`.
- **F5. Low.** Whether refusing sign-in on unconfirmed removal (D11) stops being experimental, after it has run at a real site.

## References

- [washu-tag/scout#992](https://github.com/washu-tag/scout/issues/992): the request that started the work
