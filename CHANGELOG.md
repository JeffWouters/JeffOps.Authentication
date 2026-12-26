# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/) from 1.0 on.

## [Unreleased]

The next release is 0.3.0-alpha (`VersionPrefix` in `src/Directory.Build.props`; CI still takes the version from the tag).

### Security

- **A fresh sign-in must be made for the request it answers** (D36). `prompt=login`, `max_age` beyond the sign-in's age and
  `jeffops_signed_in_after` were satisfied by any sign-in at this server after the required time, also a federation
  callback the provider answered from its single sign-on session without the user (for example a plain
  `signin/{provider}?returnUrl=/` started just before coming back to a crafted authorize URL). The sign-in cookie now
  carries a proof (`FreshSignIn.ProofClaim`, `jeffops:fresh`: the time met and a SHA-256 of the return URL), added only by
  a federation, tenant OIDC or SAML callback that answers a fresh round and passed the `auth_time` / `AuthnInstant` check,
  and by every local password or passkey sign-in. The authorize endpoint accepts a fresh sign-in only with a proof for that
  very URL, at or after the required time; the device confirmation needs a proof at or after the code's creation.
  **Behaviour change for hosts with their own login UI:** a sign-in made with `SignInPrincipal.Create` alone no longer
  answers `prompt=login`; call `FreshSignIn.Stamp(principal, now, returnUrl)` for an interactive sign-in. Whether a round
  is fresh is decided once, at the challenge, and kept in its protected state (`FreshSignIn.StateKey` in the OpenIddict
  client's properties, the tenant OIDC pending record, the SAML RelayState): a callback stamps a proof only for a state
  that carries it, so a return URL whose required time lies a few seconds ahead (no `prompt=login` sent) never gets one.
  **Behaviour change:** tenant OIDC and SAML providers now fail a fresh round (`reauthentication_required`) whose answer has
  no `auth_time` / `AuthnInstant`, and never stamp without one.
- **Step-up and `max_age` go by when the user authenticated; tokens say so in `jeffops:authenticated_at`** (D37). A
  federation callback signed the browser in "now", and step-up and `max_age` followed, so a round the provider answered
  from its session renewed `step_up`. The sign-in cookie now carries `SignInPrincipal.AuthenticatedAtClaim`
  (`jeffops:authenticated_at`): the provider's `auth_time` / `AuthnInstant` for a provider sign-in, now for a local one
  and for a fresh round whose provider doesn't say; otherwise no fresher than the browser's earlier sign-in to the same
  account through the same provider and login, adding no factor (else unknown). The `step_up` claim and the authorize
  endpoint's `max_age` check use it; `AccessContextReader.IsSteppedUp(…, maxAge, now)` measures its age from it (missing:
  never recent), and tenant-switch tokens copy it. A provider's sign-in cookie from before counts as unknown. Issued ID and access tokens carry it
  as a new NumericDate claim `jeffops:authenticated_at`; `auth_time` is unchanged (this server's sign-in, which the
  session's lifetime and revocation count from, and which the kit hands to products). Fail closed: a provider with
  `RequireAuthTime` is refused for any answer without `auth_time`, fresh or not; with no time to go by at all, tokens
  carry no `jeffops:authenticated_at` and no `step_up`, and any `max_age` is unmet (sign in again; `prompt=none`:
  `login_required`). A refresh token without the claim (unknown, or issued before) refreshes without `step_up`.
  **Relying parties** that need when the user authenticated read `jeffops:authenticated_at` and treat its absence as
  stale. `StartSessionCommand` has new optional `AuthenticatedAt` and `AuthenticationTimeUnknown`;
  `SessionBuilder.UserClaims` a new overload.
- **`RequireAuthTime` per provider** (Entra and OIDC providers, default off): a fresh round whose ID token has no
  `auth_time` is refused (`reauthentication_required`) instead of trusting the provider to have honoured `prompt=login`.
  Turn it on only for a provider that sends `auth_time` (Entra: the optional ID token claim). With it on, any answer
  without `auth_time` is refused, fresh round or not (D37). Turning it off again for such a provider reopens the
  fresh-sign-in bypass for answers without `auth_time`.

### Performance

- **One Key Vault call per refresh, none per authorize** (PERF-AUTHN-2). While another provider (Key Vault) signs and
  `TokenServer:LocalServerTokenSigning` is on (new option, default off), refresh tokens, authorization codes, device and
  user codes are signed with HMAC-SHA512 under a key derived from the database
  store's encryption key (`DatabaseKeyStore.GetServerTokenSigningKeys`), never published and accepted only for those token
  types; access and ID tokens are pinned to the provider's key. Refresh tokens signed by the provider before the change
  still redeem, and locally signed ones are accepted with the option off too (it is the kill switch). A remote signer (`IRemoteSigner`, implemented by the Key Vault key) is awaited instead of blocking a
  thread, for tokens and logout tokens; the Key Vault key versions are read and refreshed asynchronously, at start
  (`ITokenKeyProvider.LoadAsync`, default no-op). No ID token on a refresh that narrows the scope without `openid`, nor for
  a client with `ClientDefinition.IdentityTokenOnRefresh` off (default on). A rollback to a version before this change
  can't read the locally signed refresh tokens: their users sign in again. That is why local signing is opt-in
  (`LocalServerTokenSigning`): ship with it off first, so the rollback target accepts both kinds.
- **Store maintenance on one instance** (PERF-AUTHN-11, PERF-AUTHN-5). The sweep runs every five minutes (plus up to 30 s
  at random) instead of every minute, and each sweep and prune pass runs on one instance only: the first to claim its row
  in the new `MaintenanceLeases` table for the interval. A pass holds its lease until a deadline one interval ahead and is
  stopped there, so passes never overlap; a pass that failed or was stopped hands the lease back and the next wake-up
  runs it again. The batched deletes are ordered (no more EF warning 10102). New
  indexes on the token and authorization tables' `CreationDate` (the prune) and `Subject` (finding a subject's clients),
  built online where the edition can. SQL Server migration `StoreMaintenanceLeases`.
- **Signing out answers at once** (PERF-AUTHN-V3). The clients holding a grant of the subject are found with one query
  of distinct client ids (no tracked entities, no per-row lookups); the back-channel logouts of a single ended session
  (sign-out, refresh-token reuse) are sent in the background with the same timeout and retries, so a slow client no
  longer holds the sign-out page. Ending all of an account's sessions still waits for the first attempt. At most 32 first
  attempts run at once (event 8826 when full). Stopping waits for the logouts in flight until the host's shutdown timeout,
  then cancels them; every logout dropped because of shutdown, also one enqueued after stop, is logged with its client id
  (event 8825). Nothing is stored.
- **ETag on discovery and the key set** (PERF-AUTHN-9). Both carry an ETag (a hash of the document) next to the
  five-minute `Cache-Control`; a request with a matching `If-None-Match` is answered 304 without a body.
- **Cheaper starts** (PERF-AUTHN-12). With `migrateOnStartup`, every SQL Server persistence package reads the pending
  migrations first and takes EF's migration lock only when one is pending. Seeding rewrites a scope only when configuration
  changed it.

### Security

- **Security events** (AZ-3). `SecurityEvents` (category `JeffOps.Authentication.SecurityEvents`, event ids 8861–8865)
  writes one line per event, starting with a fixed name a host's alerts can match: `sec:sign_in_failed` (a provider's
  answer refused at the federation callback, a wrong local password, code or passkey, an inactive account; reason
  `invalid_callback` for a callback without a valid sign-in state; with `silent` for `prompt=none` rounds, which are
  written at Information, the rest at Warning), `sec:lockout` (a local sign-in step refused for a locked account),
  `sec:refresh_reuse` (a refresh token used again after the leeway), `sec:client_auth_failed` (any `invalid_client`
  answer) and `sec:account_deleted_retention` (per retention pass and rule, `inactive` or `no_access`: a count, no account
  ids; each deletion is audited as `account.deleted`). A line carries the opaque account id and a configured client id
  only (`-` otherwise), never an address, a name or a client IP. Failed and locked-out `LocalSignInResult`s now carry the
  account id when the step found one.- **Accounts nobody uses** (D35, AUTHN-12). `InactiveAccounts:DeleteWithoutAccessAfter` deletes an account that never
  received access (no sign-in that gave a client a code, no Tenancy membership) that long after it was created, without
  notice (reason `no_access`). `InactiveAccounts:DeleteAfterMonths` counts inactivity in calendar months instead of
  `DeleteAfter`. **Breaking:** the inactivity notice is no longer an `INotifier` user notification
  (`account.deletion_scheduled`) but an `AccountDeletionNotice` for the host's `IAccountDeletionNotifier` (address, date,
  `InactiveAccounts:NoticeTexts` by language, idempotency key); without one registered, inactive accounts are not deleted
  at all (Warning 8843). Each account is claimed in the replay store before it is told or deleted, so several instances
  tell and delete it once; an account that couldn't be deleted is told afresh before it goes. Deleting an account also
  clears the email address on the invitations it accepted. SQL Server migration `AccountAccessAndNotice` (existing
  accounts count as having received access).
  - The no-access rule needs `InactiveAccounts:NoAccessRuleSince` (UTC, at most two days from startup): only accounts
    created after it are deleted, older ones count as having received access. Refreshes and PAT exchanges record access
    too, so a sign-in on an instance from before this change still counts.
  - An account the sweep deletes is first claimed in its row (new status `AccountStatus.Deleting`, only while still due);
    a sign-in, refresh or PAT exchange saves its use only while the account is active, and is refused
    (`account_inactive`) while it is being deleted, instead of failing. Enable and disable leave a deleting account alone.
  - One account whose deletion or notice fails is skipped and given back; the others still go (Warning 8844, a count).
  - **Breaking (API):** `IAccountRepository` changed: `ListToWarnOfDeletionAsync` takes a `queuedBefore`, and it gained
    `ListWithoutAccessAsync`, `ReadRetentionStateAsync`, `TryMarkNoticeSentAsync`, `MarkAccessSeenAsync`,
    `TrySaveUseAsync`, `TryClaimWithoutAccessAsync`, `TryClaimInactiveAsync`, `ReleaseDeletionClaimAsync` and `Forget`.
    `InactiveAccountsResult` has two more positional parameters (`DeletedWithoutAccess`, `Failed`, both defaulting to 0),
    which changes its constructor and deconstruction. `DeleteInactiveAccountsHandler` takes `IAccountAccessEvidence`,
    `IAccountDeletionNotifier` and `IReplayCache`; `StartSessionHandler` and `RefreshSessionHandler` no longer take
    `IUnitOfWork`. `AccountStatus` has a new member, `Deleting`.

- `Microsoft.Bcl.Cryptography` pinned to 10.0.16: 10.0.2, pulled in by the token libraries, has a high severity advisory.
- **Anonymous store growth** (D32). Pushed authorization requests, device and user codes, the OpenIddict client's state
  tokens (a sign-in at an upstream provider) and authorization codes are deleted every minute once expired longer than
  `TokenServer:ShortLivedRetention` (default 5 minutes, at most 1 hour) instead of after `PruneAfter` (14 days); refresh
  and access tokens keep `PruneAfter`. A pushed request lives `TokenServer:Par:RequestLifetime` (default 10 minutes,
  1–15; was 1 hour) so a sign-in with MFA still completes, its parameters may add up to
  `TokenServer:Par:MaxParametersBytes` (default 8,192, 1,024–65,536) and its `state` to `TokenServer:Par:MaxStateLength`
  characters (default 512, 64–4,096; OpenIddict-based clients need about 2,048) (`invalid_request` above that); the
  parameters are counted in UTF-8 bytes, `state` in UTF-16 characters. An index on the tokens' (`Type`,
  `ExpirationDate`) serves the sweep (SQL Server migration `TokenSweepIndex`, built online where the edition allows).
  `signin/{provider}`, `account/login/discover` and
  `connect/authorize` refuse a return URL over 2,048 characters or a login hint over 256: 400, or at `connect/authorize`
  an `invalid_request` error for the client.
- **Encryption key rotation** (AUTHN-11): the database encryption key (refresh tokens and codes) rotates every
  `SigningKeys:EncryptionRotationInterval` (90 days), also while Key Vault signs. A successor only decrypts for
  `ActivationDelay` before it encrypts, so every replica has loaded it; the old key decrypts for `Overlap`, then retires
  (events 8206, 8207). The server's credentials now also reload when the database store changes while another provider signs.
- **Login hardening** (AUTHN-21): without tenant-registered providers, the sign-in pages' `form-action` lists only the
  providers and the clients' redirect origins instead of any `https:`; discovery and the key set answer
  `Cache-Control: public, max-age=300`; a claim the provider left out for having too many values (Entra's group overage)
  reaches the client as `<type>_overage=true`, so a missing list is not read as no groups.
- **Replicas starting together** (AUTHN-13): seeding scopes and clients is tried again (up to 5 times, event 8808) when
  another instance wrote the same rows at the same moment, instead of the process exiting at startup.
- **`email_verified` in every user token** (AUTHN-18): access tokens (sessions, personal access tokens, impersonation
  and tenant switch) carry `email_verified` next to `email`, ID tokens with the `email` scope too. `email_verified` is
  this server's own claim now: **breaking** for a client listing it in `UpstreamClaims` (startup fails).
- **Provider refresh tokens go at sign-out** (AUTHN-6): signing out of a session deletes the provider's refresh token
  kept for it at once, not at the next maintenance pass. It is kept for the longest client session lifetime.
- **Upstream roles and groups follow the provider** (AUTHN-5): at each session check the provider's new ID token gives
  the latest values of the claims clients take from it (`UpstreamClaims`) that the provider puts in every ID token
  (`ExternalProviderInfo.IdentityTokenClaims`; Entra: `wids`, `groups`, `roles`, `acct`; OIDC providers:
  `IdentityTokenClaims`, default none); they replace the sign-in's values in the session's tokens from then on, so a
  withdrawn role is gone within one check interval. Kept with the provider's refresh token (Data Protection). **Breaking**
  for custom `IProviderSessionChecks`: `StandsAsync` became `CheckAsync`, returning `ProviderSessionCheck`.
- **Back-channel logout** (AUTHN-10): only clients holding a token of the account that hasn't expired are told; a
  client that can't be reached, or answers 5xx, 408 or 429, is tried again after 5, 10, 20, 30, 60 and 60 seconds,
  independent of the request (in memory: a restart drops waiting retries; event 8823 when giving up, 8824 when over
  1,000 wait); every attempt carries a new logout token that expires after 2 minutes (was 1 hour); a refresh token used
  again after the reuse leeway tells the clients that its session ended.
- **Key Vault rotation: publish first, sign later** (AUTHN-9). The provider publishes the two newest enabled versions
  of the key (also right after a restart) and a new version signs only `KeyVault:ActivationDelay` (default 1 hour, at
  least twice the check interval) after Key Vault created it; until then the version before it signs. A disabled
  version is dropped at the next check. `KeyVault:RefreshInterval` defaults to 5 minutes (was 1 hour). Event 8403 logs
  a newly published version. The identity needs to list the key's versions (Key Vault Crypto User does).
- **No unused database signing keys** (AUTHN-19): while another provider signs (Key Vault, a certificate), the database
  key store creates no signing key, rotation doesn't run, and signing keys left in the table are retired at start
  (event 8205).
- **Device codes** (AUTHN-7): approving one needs a sign-in made after the device asked for it, otherwise the user signs
  in again (providers are asked to authenticate again); the confirmation shows when the device asked; a client limited
  to some providers never shows its confirmation to another sign-in; device and user codes live 5 minutes (was 10).
- **PAR is opt-in per client** (`ClientDefinition.AllowPushedAuthorization`; `RequirePushedAuthorization` implies it).
  **Breaking:** a code-flow client no longer gets the PAR permission by default, and while no client may push,
  `connect/par` isn't served or advertised.
- **Per-client protocol limits** (D34): every protocol request counts per client and caller address, whatever
  credentials it carries (`ProtocolPerClientAddress`, 300 a minute, below the 600 per address), so callers naming a
  public client can't lock out its users. A request naming no client, an unknown one, or one longer than 200 characters
  counts as the one unknown client; where clients are authenticated, a Basic header that can't be read is refused with
  400. A confidential client's own bucket counts in addition only at the endpoints where OpenIddict authenticates clients
  (token, introspection, revocation, PAR, device authorization), and only once a secret was checked or an assertion
  validated: a forged Basic header elsewhere neither skips counting nor uses up the real client's permits. A confidential
  client is held to `ProtocolPerClientAddress` from each of its addresses too: raise it for a busy BFF behind one address.
- **Bounded limiter memory**: partitions are kept by a 128-bit hash of their name; values over 320 characters (email
  addresses) count by their SHA-256. A megabyte-long `client_id` or email address no longer makes the limiter keep it.
- **What anonymous callers make the store keep** (D32, D34): a public client's pushed and device requests count per
  client and address first (`StoringPerClientAddress`, 10 a minute), then, once OpenIddict found them valid and just before
  they are stored, from all addresses together (`StoringPerPublicClient`, 60 a minute); a full limiter refuses new
  partitions of these limits. Upstream OIDC sign-ins no longer store their state (the OpenIddict client's token storage is
  disabled, as in the BFF; the state travels in the protected state parameter), so `signin/{provider}` has only a limit
  per address (`UpstreamSignInsPerAddress`, 10 a minute, IPv6 by /48), answered by the login page (`error=busy`,
  `Retry-After`). The arithmetic is in DESIGN.md §7.3.2.
- With a module switched off, its enterprise routes refuse registering a provider or creating a SCIM token (404).
- 429 answers are logged once per window and limit (event 8805, `rate_limit_refused`), not per request.

### Added

- **Feature switches** (`TokenServer:Features`, D33, all on by default): `Introspection`, `ClientCredentials`, `JwtBearer`,
  `PersonalAccessTokens`, `Scim`, `TenantOidc`, `TenantSaml`. Off, the endpoint isn't served or advertised, the grant is
  unsupported, the module maps no routes; a client configured with a grant that is off stops the server at startup.
  Data stored for a module that is off is reported at startup, one Warning per module with a row count and no tenant
  (`feature_off_with_data feature=Scim rows=N`; events 8806 and 8903).

### Added

- **Silent step-up** (`prompt=none` with `acr_values`): a sign-in that lacks only the requested authentication contexts
  is asked of its own provider with `prompt=none` instead of answering `login_required`; the client gets a code with the
  provider's `acrs`, or `interaction_required`. Only for the same login at the same provider and its existing account
  (never created or linked); the sign-in's time and cookie expiry are kept, so fresh sign-ins (`prompt=login`, `max_age`)
  stay interactive. `CompleteExternalSignInCommand` gains `ExistingAccountOnly`.

### Changed

- OpenID Connect provider registrations keep their own response mode: nothing is pinned (with none set, OpenIddict asks
  for the code flow's default, the query, as before). A provider that answers in the fragment (`response_mode=fragment`)
  reaches the federation callback through a small page that posts the answer back from the same origin, so a silent
  step-up still sees the browser's sign-in.

- A provider's error answer at the federation callback now goes back to the login page (`error=provider_error`) instead
  of an error page (OpenIddict client error passthrough).

## [0.2.0-alpha] - 2026-10-20

What a product needs to move its web sign-in onto a shared token server without losing what its Entra sign-in gave it.

### Added

- **Upstream identity for first-party clients** (`Clients[].ForwardUpstreamIdentity`, `Clients[].UpstreamClaims`): the
  provider, the user's issuer and subject there (`idp`, `idp_iss`, `idp_sub`) and chosen provider claims in the client's
  access tokens, only from providers configured on the server, audited.
- **Authentication contexts through providers** (`acr_values`): passed to the provider (Entra: the `claims` parameter
  with `acrs`); a sign-in through a configured provider that didn't report them signs in again once. Clients receive the
  provider's `acrs` through `UpstreamClaims`.
- **Checking sessions with their provider again** (`Providers:{name}:SessionCheckInterval`, Entra and OIDC providers): the
  provider's refresh token is kept with the session and redeemed at most once per interval; a provider that refuses it ends
  the session, with back-channel logout. New table `ProviderSessions` (migration `ProviderSessions`).
- **Session lifetime per client** (`Clients[].SessionLifetime`). Ended sessions and spent refresh tokens are kept for the
  longest lifetime of any client.
- **Skipping the login page** (`Clients[].SkipLoginPage`): a client with exactly one provider can send its users straight
  to it.
- **Deleting accounts**: by the user (`DELETE account`) or an operator (`DELETE admin/accounts/{id}`), both with step-up,
  and for inactivity (`InactiveAccounts:DeleteAfter`, warned `WarnBefore` ahead through `INotifier`). Modules erase their
  own data (`IAccountDataEraser`); the only administrator of a tenant and SCIM-provisioned accounts can't be deleted.
  Event `auth.account.deleted.v1`. New columns `Accounts.LastActiveAtUnixMs` and `DeletionWarnedAtUnixMs` (migration
  `AccountActivity`; existing accounts count as active from the migration).
- **`tenant_hint` on the BFF's `/bff/login`**, passed on to the token server (tenant ids only).

### Upgrading

- Two SQL Server migrations, `ProviderSessions` and `AccountActivity`: apply them before the new version starts, as you
  apply migrations now.
- Sign-ins, refreshes and personal access token exchanges now record the account's activity: at most one write per account
  per day.
- Hosts with their own `IAccountRepository`: it has three new members (`ListToWarnOfDeletionAsync`,
  `ListDueForDeletionAsync`, `Remove`).

## [0.1.0-alpha] - 2026-10-20

First public preview.

### Added

- **Token server** on OpenIddict: authorization code + PKCE, refresh with live revalidation, client credentials, personal
  access tokens, userinfo, end-session, back-channel logout, pushed authorization requests, device authorization grant,
  `private_key_jwt`, DPoP (with server nonces and `dpop_jkt`), workload identity federation; signing keys in the database or Azure Key Vault.
- **Sign-in**: OpenID Connect providers, Microsoft Entra, SAML 2.0 (signed requests, IdP-initiated logout), local accounts (passwords, TOTP, recovery codes,
  passkeys, lockout, verification, reset) and a hosted login UI.
- **Enterprise**: DNS-verified tenant domains, per-tenant SSO and SSO-only, SCIM 2.0 provisioning of users and groups.
- **Tenancy**: tenants shared across products, with memberships from linked Entra directories, invitations, tenant SSO, SCIM
  and product signup; tenant administrators and platform operators, and the policies the token server and Enterprise use.
- **Delegation**: impersonation with target approval and break-glass, lockbox tenant access, tenant switch.
- **Authorization**: permissions, scopes, roles, attribute policies, ceilings, and management with four-eyes approval,
  break-glass, recertification and group role assignments.
- **Clients**: JWT validation (with DPoP) for resource services, service tokens, a backend-for-frontend with YARP.
- **Entitlements**: `RequireEntitlement` endpoint convention answering 402.
- **Testing**: an in-memory test token issuer and fakes for consumers' tests.
- **Providers per client** (`Clients[].Providers`): each product signs in through its own app registration at the provider
  (its own consent screen); the login page names the client and offers only its providers. Entra `Scopes` is configurable.

### Security

- **Hardening from a full security review (2026-10):** the token server's own APIs accept only tokens issued for them
  (`account` scope, audience `jeffops-account`; the BFF fetches one for `/bff/account/*`); tokens from personal access tokens
  never act as the user's own session; platform administrators get no personal access tokens; a tenant's provider claims
  only accounts its provisioning created, other existing accounts are linked after their owner confirms; verified domains are
  re-checked daily and operators can revoke them.
- Delegated administration is held to a ceiling; tenant headers scope only service tokens and the BFF strips them; ABAC
  treats missing attributes as unknown (Deny fails closed); role-change requests expire and can't be decided twice;
  device-flow confirmation names the real client; local sign-in counts parallel guesses and caps emailed codes.
  `prompt=login` and `max_age` reach upstream providers, and their older authentication is refused. The email-domain
  allow-list needs verified emails. SAML metadata downloads are bounded, and cached metadata is bound to its source.
  Providers without certificates are refused. Suspended tenants' SCIM, providers and domains stop working.
- Rate limits are on by default (`JeffOps:RateLimiting`). Clients removed from configuration are deleted. Token keys stay
  consistent across instances, and outside Development the Data Protection key ring must be persisted and encrypted
  (`JeffOps:DataProtection:KeyDirectory` is new). BFF and PAT cache entries are bound to their keys: BFF users sign in once
  more after upgrading. DPoP proofs may be dated at most a minute ahead, with a per-key quota at resource services. CI pins
  actions to commits, restores from lock files and nuget.org only, releases only tags on `main`, and attests provenance.
- PKCE is S256 only; client assertions are single-use; end-session signs out without asking only for a request that names
  the session (`id_token_hint`), otherwise the user confirms. Impersonation tokens never carry `step_up` and get no ID
  token; step-up expires with `Mfa:StepUpMaxAge`. Local registration follows the email-domain policy, recovery codes are
  80-bit (earlier 40-bit codes are refused; users generate new ones), and a reset that verifies an email removes earlier
  second factors. SCIM tokens can expire and SCIM writes are audited; SAML assertions must be encrypted with RSA-OAEP
  and AES-GCM. Resource services accept only `at+jwt` access tokens. Outside Development, `AllowedHosts: *`, unlisted
  proxy hops, short decision-cache keys and placeholder client secrets fail startup.

Fixed before the first release, from an independent review of DPoP, SAML, delegation and SCIM (see the commit history for
details): DPoP-bound tokens are enforced on the token server's own APIs and as actor tokens; SAML responses are bound to the
signed assertion (rewrapped assertions were accepted); SCIM can only provision addresses in the tenant's verified domains;
partner impersonation honours lockbox approval and the relationship's ceiling; creating SCIM tokens needs the
`auth.enterprise.scim_tokens` policy. `AccessLevel.Delegated` now ranks below
`Organization`. Fuzz tests cover the DPoP proof validator and the SCIM parsers.

### Dependencies

- Only permissively licensed packages, without exceptions: `Microsoft.Data.SqlClient` 7.x (Entra authentication to SQL
  Server is now its optional `Microsoft.Data.SqlClient.Extensions.Azure` package), and SqlClient's proprietary native
  networking is excluded in favour of its managed networking. Consumers who want the same: see docs/DESIGN.md §6.5.

[Unreleased]: https://github.com/JeffWouters/JeffOps.Authentication/compare/v0.2.0-alpha...HEAD
[0.2.0-alpha]: https://github.com/JeffWouters/JeffOps.Authentication/compare/v0.1.0-alpha...v0.2.0-alpha
[0.1.0-alpha]: https://github.com/JeffWouters/JeffOps.Authentication/releases/tag/v0.1.0-alpha
