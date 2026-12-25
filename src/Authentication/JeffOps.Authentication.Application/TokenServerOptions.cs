namespace JeffOps.Authentication.Application;

/// <summary>
/// Options of the token server. Bound from <see cref="SectionName"/>.
/// </summary>
public sealed class TokenServerOptions
{
    public const string SectionName = "JeffOps:TokenServer";

    /// <summary>The issuer URL (absolute). Required outside Development.</summary>
    public Uri? Issuer { get; set; }

    /// <summary>
    /// The absolute lifetime of an interactive session, from sign-in; refreshing never extends it. A client can have its own
    /// (<see cref="ClientDefinition.SessionLifetime"/>).
    /// </summary>
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(8);

    /// <summary>
    /// The longest session lifetime of any client: what concerns a session (ended sessions, spent refresh tokens) is kept at
    /// least this long, so it is still recognised while the session's tokens can be refreshed.
    /// </summary>
    public TimeSpan LongestSessionLifetime =>
        Clients.Aggregate(SessionLifetime, (longest, client) => client.SessionLifetime is { } own && own > longest ? own : longest);

    /// <summary>The session lifetime of <paramref name="clientId"/>'s grants: its own, else <see cref="SessionLifetime"/>.</summary>
    public TimeSpan SessionLifetimeOf(string? clientId) =>
        Federation.ClientProviders.Find(this, clientId)?.SessionLifetime ?? SessionLifetime;

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The audience of access tokens for the token server's own APIs, issued for the <see cref="AccountApi.Scope"/> scope only
    /// (never together with an API audience). Clients that call these APIs must be allowed that scope. Default:
    /// <c>jeffops-account</c>.
    /// </summary>
    public string AccountAudience { get; set; } = "jeffops-account";

    /// <summary>
    /// How long a refresh token that was just redeemed may be redeemed again, so two concurrent refreshes don't sign the user
    /// out. Outside this window, reusing a refresh token revokes the whole token chain. Zero disables the leeway.
    /// </summary>
    public TimeSpan RefreshTokenReuseLeeway { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The prefix of extension grant types, e.g. <c>urn:jeffops:grant-type:pat</c>.</summary>
    public string ExtensionGrantNamespace { get; set; } = "urn:jeffops:grant-type";

    /// <summary>API scopes and the audiences their tokens are issued for, e.g. <c>api</c> → <c>["api"]</c>.</summary>
    public IDictionary<string, List<string>> ApiScopes { get; } = new Dictionary<string, List<string>>(StringComparer.Ordinal);

    public MfaOptions Mfa { get; } = new();

    public PatOptions Pat { get; } = new();

    /// <summary>
    /// How long a client's back-channel logout endpoint gets to answer before it is given up on (the session ends here
    /// regardless). Clients are told at the same time, so ending a session takes at most this long. Default: 5 seconds.
    /// </summary>
    public TimeSpan BackchannelLogoutTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>The OAuth clients the server seeds and keeps in sync at startup.</summary>
    public IList<ClientDefinition> Clients { get; } = [];

    /// <summary>The authentication scheme the authorize endpoint challenges when nobody is signed in (the login UI).</summary>
    public string SignInScheme { get; set; } = "JeffOps.SignIn";

    /// <summary>The permission an operator needs to disable or enable accounts.</summary>
    public string AccountAdministrationPermission { get; set; } = "auth.accounts.manage";

    /// <summary>The permission a service needs to look up accounts (contact details, by email).</summary>
    public string DirectoryLookupPermission { get; set; } = "auth.accounts.lookup";

    public string PatGrantType => $"{ExtensionGrantNamespace}:pat";

    /// <summary>
    /// Whether DPoP proofs at the token endpoint must carry a nonce this server issued (RFC 9449 §8), so a proof can't be made
    /// in advance. A request without a valid one is answered <c>use_dpop_nonce</c> with a fresh nonce in the
    /// <c>DPoP-Nonce</c> header; clients retry with it. Default: false.
    /// </summary>
    public bool RequireDpopNonce { get; set; }

    /// <summary>
    /// Whether the tokens only this server reads back (refresh tokens, authorization codes, device and user codes) are signed
    /// with a local key derived from the database's encryption key while another provider (Key Vault) signs, instead of one
    /// remote signature each (PERF-AUTHN-2). Tokens signed that way are accepted whatever this says, so turning it off again is
    /// the kill switch: nothing issued is refused. A build from before local signing can't validate them, so once it is on, a
    /// rollback to such a build signs everyone out. Default: false.
    /// </summary>
    public bool LocalServerTokenSigning { get; set; }

    /// <summary>
    /// How long tokens and authorizations that can no longer be used (expired, redeemed, revoked, or of an ended
    /// authorization) are kept before they are pruned. Never less than <see cref="LongestSessionLifetime"/>: a redeemed refresh token
    /// stays while it could be presented, so its reuse is still recognised. Valid tokens are never pruned. Default: 14 days.
    /// </summary>
    public TimeSpan PruneAfter { get; set; } = TimeSpan.FromDays(14);

    /// <summary>
    /// How long the store keeps the short-lived entries anyone can make it write (pushed authorization requests, device and
    /// user codes, the state of a sign-in at an upstream provider) and authorization codes once they have expired. They are
    /// deleted every five minutes, on this horizon rather than <see cref="PruneAfter"/>: nothing reads them after expiry, and no
    /// reuse check needs them (a code is single-use and lives minutes). At most 1 hour. Default: 5 minutes.
    /// </summary>
    public TimeSpan ShortLivedRetention { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Bounds on pushed authorization requests (PAR, D32).</summary>
    public PushedAuthorizationOptions Par { get; } = new();

    /// <summary>Protocol features a deployment can switch off when none of its clients uses them. All on by default.</summary>
    public TokenServerFeatures Features { get; } = new();

    /// <summary>
    /// How often spent tokens and authorizations are pruned: one instance a time, the first to claim the pass, starting within
    /// five minutes of startup. Zero disables it, for hosts that prune them themselves; expired replay entries and sessions
    /// are still deleted every five minutes. Default: 1 hour.
    /// </summary>
    public TimeSpan PruneInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Deleting accounts that never received access, or nobody uses any more. Off by default.</summary>
    public InactiveAccountOptions InactiveAccounts { get; } = new();

    /// <summary>
    /// The grant type of the extension grant <paramref name="name"/>: <c>{ExtensionGrantNamespace}:{name}</c>, or the name itself
    /// when it is already a URN (standard grants such as RFC 7523's JWT bearer grant).
    /// </summary>
    public string ExtensionGrantType(string name) =>
        name.StartsWith("urn:", StringComparison.Ordinal) ? name : $"{ExtensionGrantNamespace}:{name}";
}

/// <summary>
/// Bounds on what a pushed authorization request may store (D32), bound from <c>JeffOps:TokenServer:Par</c>. A larger request
/// is refused with <c>invalid_request</c> before anything is stored. OpenIddict-based clients (the BFF among them) send a sealed
/// state token of about 2 KB as <c>state</c>: such a client can push only with <see cref="MaxStateLength"/> raised to about 2048.
/// </summary>
public sealed class PushedAuthorizationOptions
{
    /// <summary>The longest <c>state</c>, in UTF-16 characters (<see cref="string.Length"/>): 64 to 4096. Default: 512.</summary>
    public int MaxStateLength { get; set; } = 512;

    /// <summary>
    /// The most a request's parameters (names and values) may add up to, in UTF-8 bytes (as stored, not UTF-16 characters):
    /// 1024 to 65536. Default: 8192.
    /// </summary>
    public int MaxParametersBytes { get; set; } = 8 * 1024;

    /// <summary>
    /// How long a pushed request can be used (its <c>request_uri</c>'s <c>expires_in</c>): 1 to 15 minutes. Default: 10 minutes.
    /// The browser comes back to <c>connect/authorize?request_uri=…</c> after signing in, MFA included, so this must cover a
    /// whole sign-in.
    /// </summary>
    public TimeSpan RequestLifetime { get; set; } = TimeSpan.FromMinutes(10);
}

/// <summary>
/// Switches for what the token server offers (docs/DESIGN.md D33). Off, a feature is gone, not just refused: its endpoint isn't
/// served and discovery doesn't advertise it, its grant type is unsupported, and its module maps no routes. A client configured
/// with a grant that is switched off stops the server at startup. All on by default. Bound from
/// <c>JeffOps:TokenServer:Features</c>.
/// </summary>
public sealed class TokenServerFeatures
{
    /// <summary>The introspection endpoint (RFC 7662, <c>connect/introspect</c>).</summary>
    public bool Introspection { get; set; } = true;

    /// <summary>The <c>client_credentials</c> grant (service principals).</summary>
    public bool ClientCredentials { get; set; } = true;

    /// <summary>The JWT bearer grant (RFC 7523, <c>urn:ietf:params:oauth:grant-type:jwt-bearer</c>): workload identity federation.</summary>
    public bool JwtBearer { get; set; } = true;

    /// <summary>The personal access token grant (<see cref="TokenServerOptions.PatGrantType"/>).</summary>
    public bool PersonalAccessTokens { get; set; } = true;

    /// <summary>SCIM provisioning (the Enterprise module's <c>scim/v2</c> routes).</summary>
    public bool Scim { get; set; } = true;

    /// <summary>OpenID Connect providers tenants register themselves (<c>signin/oidc/tenant-oidc-{id}</c>).</summary>
    public bool TenantOidc { get; set; } = true;

    /// <summary>SAML providers tenants register themselves (<c>signin/saml/tenant-{id}</c>).</summary>
    public bool TenantSaml { get; set; } = true;
}

/// <summary>The strong-authentication policy (docs/DESIGN.md §8.1).</summary>
public sealed class MfaOptions
{
    /// <summary>Refuse sign-ins that were not multi-factor. Off by default: whether MFA is available depends on the provider.</summary>
    public bool RequireForSignIn { get; set; }

    /// <summary>Step-up-protected actions need a multi-factor sign-in.</summary>
    public bool RequireForSensitiveActions { get; set; } = true;

    /// <summary>
    /// How recent that multi-factor sign-in must be (RFC 9470 <c>max_age</c>). Tokens carry <c>step_up</c> only while the
    /// sign-in (<c>auth_time</c>) is at most this old, and the token server's own step-up checks read <c>auth_time</c> too; after
    /// that the user signs in again (<c>prompt=login</c> or <c>max_age</c>). Zero: one multi-factor sign-in covers the whole
    /// session. Default: 15 minutes.
    /// </summary>
    public TimeSpan StepUpMaxAge { get; set; } = TimeSpan.FromMinutes(15);
}

/// <summary>Personal access tokens (docs/DESIGN.md §7.4).</summary>
public sealed class PatOptions
{
    public string Prefix { get; set; } = "pat_";

    public TimeSpan DefaultLifetime { get; set; } = TimeSpan.FromDays(30);

    /// <summary>No token lives longer, including tokens created before the maximum was lowered.</summary>
    public TimeSpan MaxLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>Lifetime of the access token a PAT is exchanged for.</summary>
    public TimeSpan TokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Whether a PAT may be marked to allow sensitive (step-up) actions at all.</summary>
    public bool AllowSensitiveActionPats { get; set; } = true;

    /// <summary>Whether every PAT counts as stepped up. Off: only PATs created with AllowSensitiveActions do.</summary>
    public bool PatsSatisfyStepUp { get; set; }

    /// <summary>The lifetime for a request: the default, or the requested number of days within 1..max; null when out of range.</summary>
    public TimeSpan? ResolveLifetime(int? requestedDays)
    {
        if (requestedDays is null)
        {
            return DefaultLifetime < MaxLifetime ? DefaultLifetime : MaxLifetime;
        }

        var requested = TimeSpan.FromDays(requestedDays.Value);
        return requestedDays.Value >= 1 && requested <= MaxLifetime ? requested : null;
    }
}

public enum ClientKind
{
    /// <summary>Holds a secret: a BFF, a server-rendered web app, a service.</summary>
    Confidential,

    /// <summary>Holds no secret: a browser SPA, a native app, a CLI. PKCE is mandatory.</summary>
    Public,
}

/// <summary>An OAuth client the server seeds (docs/DESIGN.md §7.7).</summary>
public sealed class ClientDefinition
{
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Required for confidential clients. Outside Development it must be at least 32 characters.</summary>
    public string? ClientSecret { get; set; }

    public string? DisplayName { get; set; }

    public ClientKind Kind { get; set; } = ClientKind.Confidential;

    /// <summary>
    /// Allowed grant types: <c>authorization_code</c>, <c>refresh_token</c>, <c>client_credentials</c>, and extension grants
    /// such as <c>urn:jeffops:grant-type:pat</c>.
    /// </summary>
    public IList<string> GrantTypes { get; } = [];

    public IList<Uri> RedirectUris { get; } = [];

    public IList<Uri> PostLogoutRedirectUris { get; } = [];

    /// <summary>Scopes the client may request, e.g. <c>openid</c>, <c>profile</c>, <c>offline_access</c>, API scopes.</summary>
    public IList<string> Scopes { get; } = [];

    /// <summary>Permissions stamped on this client's client-credentials tokens (service principal grants).</summary>
    public IList<string> ServicePermissions { get; } = [];

    /// <summary>
    /// Where the server posts an OpenID Connect back-channel <c>logout_token</c> when one of the client's users is disabled,
    /// e.g. <c>https://app.example/bff/backchannel-logout</c>.
    /// </summary>
    public Uri? BackchannelLogoutUri { get; set; }

    /// <summary>
    /// The client's public keys (a JWKS document, as JSON) for <c>private_key_jwt</c> client authentication (RFC 7523): the
    /// client signs an assertion instead of sending a secret. A confidential client with keys needs no secret.
    /// </summary>
    public string? JsonWebKeySet { get; set; }

    /// <summary>
    /// Whether the client may push its authorization requests (PAR, RFC 9126, <c>connect/par</c>). Opt-in: a pushed request is
    /// stored until it is used or expires, so only clients that push may. While no client may, the endpoint isn't served.
    /// <see cref="RequirePushedAuthorization"/> implies it. Default: false.
    /// </summary>
    public bool AllowPushedAuthorization { get; set; }

    /// <summary>Whether authorization requests must be pushed first (PAR, RFC 9126). Implies <see cref="AllowPushedAuthorization"/>. Default: false.</summary>
    public bool RequirePushedAuthorization { get; set; }

    /// <summary>Whether the client may push requests: <see cref="AllowPushedAuthorization"/> or <see cref="RequirePushedAuthorization"/>, for a code-flow client.</summary>
    public bool PushesAuthorization =>
        (AllowPushedAuthorization || RequirePushedAuthorization) && GrantTypes.Any(grant => string.Equals(grant.Trim(), "authorization_code", StringComparison.Ordinal));

    /// <summary>Whether every token request must carry a DPoP proof, so tokens are bound to the client's key (RFC 9449). Default: false.</summary>
    public bool RequireDpop { get; set; }

    /// <summary>
    /// Whether a refresh gives this client a new ID token (OpenID Connect makes it optional). Off for a client that reads only
    /// the access and refresh tokens of a refresh answer: one token less to sign and store per refresh. The authorization code
    /// exchange always gives one (with <c>openid</c>), and a refresh that narrows the scope without <c>openid</c> never does.
    /// Default: true.
    /// </summary>
    public bool IdentityTokenOnRefresh { get; set; } = true;

    /// <summary>
    /// External identities that may act as this client (workload identity federation): a token from a trusted issuer (a CI
    /// system, Kubernetes, a cloud) with this subject and audience is exchanged for this client's token, with no secret.
    /// </summary>
    public IList<FederatedCredential> FederatedCredentials { get; } = [];

    /// <summary>
    /// The identity providers this client's users sign in through, by provider name (for example <c>entra-time</c>), plus
    /// <c>local</c> for local accounts. Empty: any. The login page offers only these, and the authorize endpoint asks a user whose
    /// sign-in came from another provider to sign in again, so each product can have its own app registration (and consent
    /// screen) at the provider. Providers tenants registered themselves (per-tenant SSO) are always allowed.
    /// </summary>
    public IList<string> Providers { get; } = [];

    /// <summary>
    /// Send this client's users straight to its only provider (<see cref="Providers"/> lists exactly one, not <c>local</c>)
    /// instead of the login page. The login page still shows the provider's errors. Providers tenants registered, which the
    /// login page finds by email, aren't offered to this client then. Default: false.
    /// </summary>
    public bool SkipLoginPage { get; set; }

    /// <summary>
    /// The absolute lifetime of this client's sessions, from sign-in, instead of <see cref="TokenServerOptions.SessionLifetime"/>:
    /// its refresh tokens end then. Null: the server's.
    /// </summary>
    public TimeSpan? SessionLifetime { get; set; }

    /// <summary>
    /// For first-party clients only: put the identity the user signed in with at the provider in this client's access tokens,
    /// as <c>idp</c> (the provider), <c>idp_iss</c> and <c>idp_sub</c> (for Entra the directory's issuer and the user's
    /// <c>oid</c>), so a product that knew its users by their provider identity can find them again. Only for sign-ins through
    /// providers configured on this server, never a provider a tenant registered. Default: false.
    /// </summary>
    public bool ForwardUpstreamIdentity { get; set; }

    /// <summary>
    /// For first-party clients only: claims of the provider's answer to put in this client's access tokens unchanged, for
    /// example <c>groups</c>, <c>wids</c>, <c>acct</c>. The same rule as <see cref="ForwardUpstreamIdentity"/>; this server's own
    /// claim types (<c>sub</c>, <c>tid</c>, <c>email</c>, …) can't be listed.
    /// </summary>
    public IList<string> UpstreamClaims { get; } = [];
}

/// <summary>
/// A workload identity trusted to act as a client: tokens from <see cref="Issuer"/> (validated against its published keys)
/// whose <c>sub</c> is <see cref="Subject"/> and whose <c>aud</c> contains <see cref="Audience"/>.
/// </summary>
public sealed class FederatedCredential
{
    /// <summary>The external issuer, for example <c>https://token.actions.githubusercontent.com</c>.</summary>
    public Uri? Issuer { get; set; }

    /// <summary>The exact subject, for example <c>repo:contoso/app:ref:refs/heads/main</c>.</summary>
    public string? Subject { get; set; }

    /// <summary>The audience the external token must carry. Default: this server's issuer.</summary>
    public string? Audience { get; set; }

    /// <summary>
    /// The longest lifetime (<c>exp</c> − <c>iat</c>) accepted for the external token: a stolen one is usable that long at
    /// most. Default: 2 hours (CI tokens live minutes, Kubernetes service account tokens an hour).
    /// </summary>
    public TimeSpan MaxTokenLifetime { get; set; } = TimeSpan.FromHours(2);
}

/// <summary>
/// Deleting accounts nobody uses, by two rules, each off by default:
/// <list type="bullet">
/// <item>accounts that never received access (<see cref="Domain.Accounts.Account.AccessSeenAt"/>) go
/// <see cref="DeleteWithoutAccessAfter"/> after they were created, without notice;</item>
/// <item>accounts that haven't signed in or used their tokens for a long time (<see cref="Domain.Accounts.Account.LastActiveAt"/>,
/// <see cref="DeleteAfter"/> or <see cref="DeleteAfterMonths"/>) go after a notice <see cref="WarnBefore"/> ahead, which the host's
/// <see cref="Abstractions.IAccountDeletionNotifier"/> delivers (without one, this rule doesn't run); any sign-in cancels it.</item>
/// </list>
/// Accounts that can't be deleted (the only administrator of a tenant, an account an organization provisions) are kept.
/// </summary>
public sealed class InactiveAccountOptions
{
    /// <summary>
    /// Delete accounts that never received access this long after they were created, without notice, for example
    /// <c>30.00:00:00</c>. Null (the default): never.
    /// </summary>
    public TimeSpan? DeleteWithoutAccessAfter { get; set; }

    /// <summary>
    /// When <see cref="DeleteWithoutAccessAfter"/> starts (UTC, ending in <c>Z</c>; required with it, at most two days from
    /// startup): only accounts created after it are deleted for never having received access. Set it after the moment every
    /// instance records access (a day after the deploy that brought it): an account created earlier may have received access
    /// from an instance that didn't record it. Older accounts count as having received access.
    /// </summary>
    public DateTimeOffset? NoAccessRuleSince { get; set; }

    /// <summary>Delete accounts inactive this long, for example <c>395.00:00:00</c>. Null (the default): never.</summary>
    public TimeSpan? DeleteAfter { get; set; }

    /// <summary>
    /// Delete accounts inactive this many calendar months, for example <c>13</c>; instead of <see cref="DeleteAfter"/>, not with
    /// it. Null (the default): never.
    /// </summary>
    public int? DeleteAfterMonths { get; set; }

    /// <summary>How long before the deletion the user is told. Default: 30 days.</summary>
    public TimeSpan WarnBefore { get; set; } = TimeSpan.FromDays(30);

    /// <summary>How often each instance looks for inactive accounts. Default: 1 hour.</summary>
    public TimeSpan CheckInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// The notice's text by language (<c>en</c>, <c>nl</c>, …), each with a <c>{date}</c> placeholder for the deletion date,
    /// written in that language. The notice carries every text, in this order. None: a short English text.
    /// </summary>
    public IDictionary<string, string> NoticeTexts { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether inactive accounts with access are deleted (<see cref="DeleteAfter"/> or <see cref="DeleteAfterMonths"/>).</summary>
    public bool DeletesInactive => DeleteAfter is not null || DeleteAfterMonths is not null;

    /// <summary>Whether either rule is on.</summary>
    public bool Enabled => DeletesInactive || DeleteWithoutAccessAfter is not null;

    /// <summary>An account last active at or before this moment is due for deletion at <paramref name="at"/>.</summary>
    public DateTimeOffset InactiveCutoff(DateTimeOffset at) =>
        DeleteAfterMonths is { } months ? at.AddMonths(-months) : at - (DeleteAfter ?? throw new InvalidOperationException("No inactivity rule is set."));

    /// <summary>When an account last active at <paramref name="lastActiveAt"/> is due, at the earliest.</summary>
    public DateTimeOffset DueAt(DateTimeOffset lastActiveAt) =>
        DeleteAfterMonths is { } months ? lastActiveAt.AddMonths(months) : lastActiveAt + (DeleteAfter ?? throw new InvalidOperationException("No inactivity rule is set."));
}
