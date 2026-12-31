using Microsoft.AspNetCore.WebUtilities;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Abstractions.Http;
using JeffOps.Authentication.Application;
using JeffOps.Authentication.Application.Federation;
using JeffOps.Authentication.Application.Features.Federation.CompleteExternalSignIn;
using JeffOps.Authentication.Application.Sessions;
using JeffOps.Authentication.SharedKernel.Handlers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Client.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Endpoints.Features.Federation;

/// <summary>
/// Signing in through external providers (docs/DESIGN.md §8): home realm discovery, the challenge that sends the user to the
/// provider, and the callback that links the account and signs it into the sign-in scheme.
/// </summary>
internal static partial class FederationEndpoints
{
    public const string LoginPath = "/account/login";

    public static void Map(IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup(string.Empty).AllowAnonymous().ExcludeFromDescription();

        group.MapGet("account/login/discover", Discover);
        group.MapGet("signin/{provider}", Challenge);
        group.MapMethods("signin/callback/{provider}", [HttpMethods.Get, HttpMethods.Post], CallbackAsync);
    }

    /// <summary>Sends the user to the provider for their email domain, or back to the login page to choose one.</summary>
    private static async Task<IResult> Discover(
        string? email,
        string? returnUrl,
        string? idp,
        IEnumerable<IExternalIdentityMapper> mappers,
        IHomeRealmDirectory realms,
        IOptions<FederationOptions> options,
        IOptions<TokenServerOptions> tokenServer,
        HttpContext context)
    {
        // The email becomes the provider's login hint, kept with the sign-in's state.
        if (!Abstractions.Http.SignInInputLimits.Allows(returnUrl, email))
        {
            return TooLong();
        }

        var local = LocalOrRoot(returnUrl);
        var client = ClientProviders.ForReturnUrl(tokenServer.Value, local);
        var known = mappers.SelectMany(mapper => mapper.Providers).Select(provider => provider.Name)
            .Where(provider => ClientProviders.Allows(client, provider)).ToList();

        return await HomeRealm.DiscoverAsync(email, idp, options.Value, known, realms, context.RequestAborted).ConfigureAwait(false) is { } provider
            ? Results.Redirect($"/signin/{Uri.EscapeDataString(provider)}?returnUrl={Uri.EscapeDataString(local)}&login_hint={Uri.EscapeDataString(email ?? string.Empty)}")
            : Results.Redirect($"{LoginPath}?returnUrl={Uri.EscapeDataString(local)}&email={Uri.EscapeDataString(email ?? string.Empty)}");
    }

    private static async Task<IResult> Challenge(
        string provider,
        string? returnUrl,
        string? login_hint,
        IEnumerable<IExternalIdentityMapper> mappers,
        IEnumerable<IExternalProviderChallenge> challenges,
        IOptions<TokenServerOptions> tokenServer,
        TimeProvider time,
        IReturnTargetStore returnTargets,
        HttpContext context)
    {
        // The return URL and login hint are kept with the sign-in's state until it completes: bounded, for anyone may start one.
        if (!Abstractions.Http.SignInInputLimits.Allows(returnUrl, login_hint))
        {
            return TooLong();
        }

        // Providers tenants registered aren't listed; their own sign-in endpoint checks they exist and may still be used.
        if (!mappers.SelectMany(mapper => mapper.Providers).Any(known => string.Equals(known.Name, provider, StringComparison.Ordinal))
            && !(TenantProviderNames.IsTenantProvider(provider) && challenges.Any(challenge => challenge.Handles(provider))))
        {
            return TypedResults.NotFound();
        }

        // Not one of the client's providers: the authorize endpoint would refuse the sign-in anyway, so don't send the user there.
        if (!ClientProviders.Allows(ClientProviders.ForReturnUrl(tokenServer.Value, LocalOrRoot(returnUrl)), provider))
        {
            return BackToLogin(LocalOrRoot(returnUrl), "provider_not_allowed");
        }

        if (challenges.FirstOrDefault(challenge => challenge.Handles(provider)) is { } other)
        {
            return Results.Redirect(other.ChallengePath(provider, LocalOrRoot(returnUrl), login_hint));
        }

        // Anyone may start one, and each costs a round trip to the provider and, for a long decision target, a stored row: bounded per
        // address (D34) before anything is written, so a refused request stores nothing.
        if (UpstreamLimited(context, LocalOrRoot(returnUrl)) is { } limited)
        {
            return limited;
        }

        var stateTarget = await StateReturnTargetAsync(LocalOrRoot(returnUrl), returnTargets, time, context.RequestAborted).ConfigureAwait(false);
        if (stateTarget is null)
        {
            // The store is full or refused the target: a person is asked to try again shortly, as for a rate limit.
            return BackToLogin(LocalOrRoot(returnUrl), "busy");
        }

        var properties = new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictClientAspNetCoreConstants.Properties.ProviderName] = provider,
        })
        {
            RedirectUri = stateTarget,
        };

        if (!string.IsNullOrWhiteSpace(login_hint))
        {
            properties.Items[OpenIddictClientAspNetCoreConstants.Properties.LoginHint] = login_hint;
        }

        // The client asked for a fresh sign-in: so does this server, of the provider.
        var now = time.GetUtcNow();
        if (FreshSignIn.RequiredAfter(LocalOrRoot(returnUrl), now) is { } after)
        {
            properties.Parameters[Parameters.Prompt] = PromptValues.Login;
            properties.Parameters[Parameters.MaxAge] = FreshSignIn.MaxAge(after, now);

            // Decided here, once, and kept in the protected state: only this marker lets the callback stamp a proof (D36).
            properties.Items[FreshSignIn.StateKey] = FreshSignIn.ToState(after);
        }
        else if (SilentSignIn.RequestedIn(LocalOrRoot(returnUrl)))
        {
            // Asked without the user (SilentSignIn): so is the provider. Where it would have to show the user something it
            // answers with an error instead, which the callback hands back to the client.
            properties.Parameters[Parameters.Prompt] = PromptValues.None;
        }

        // The client asked for authentication contexts (acr_values): so does this server, of the provider. Entra takes them as
        // the claims parameter (acrs); other providers as acr_values.
        // A silent sign-in asks for the client's own acr_values (its return URL carries no jeffops_acr_values; see SilentSignIn).
        var local = LocalOrRoot(returnUrl);
        if ((AuthenticationContexts.RequestedIn(local) is { Count: > 0 } requested ? requested : AuthenticationContexts.SilentlyRequestedIn(local)) is { Count: > 0 } contexts)
        {
            properties.Parameters[Parameters.AcrValues] = string.Join(' ', contexts);
            if (await IsEntraAsync(context, provider).ConfigureAwait(false))
            {
                properties.Parameters[Parameters.Claims] = AuthenticationContexts.EntraClaimsParameter(contexts);
            }
        }

        return Results.Challenge(properties, [OpenIddictClientAspNetCoreDefaults.AuthenticationScheme]);
    }

    private static IResult? UpstreamLimited(HttpContext context, string returnUrl)
    {
        var options = context.RequestServices.GetService<IOptions<Abstractions.RateLimiting.RateLimitOptions>>()?.Value;
        if (options is not { Enabled: true } || context.RequestServices.GetService<Abstractions.RateLimiting.RequestRateLimiter>() is not { } limiter)
        {
            return null;
        }

        var address = Abstractions.RateLimiting.ClientAddressPartition.Key(context.Connection.RemoteIpAddress, ipv6Prefix: 48);
        if (limiter.TryAcquire(options.UpstreamSignInsPerAddress, Abstractions.RateLimiting.RateLimitPartitions.For("upstream-signin-address", address), out var wait, refuseWhenFull: true))
        {
            return null;
        }

        // A person, not a program, is at the other end: back to the login page, which says to try again shortly.
        context.Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return BackToLogin(returnUrl, "busy");
    }

    private static async Task<bool> IsEntraAsync(HttpContext context, string provider)
    {
        // Read only when contexts are asked for: a server without OpenID Connect providers has no client service.
        if (context.RequestServices.GetService(typeof(OpenIddict.Client.OpenIddictClientService)) is not OpenIddict.Client.OpenIddictClientService clients)
        {
            return false;
        }

        var registration = await clients.GetClientRegistrationByProviderNameAsync(provider, context.RequestAborted).ConfigureAwait(false);
        return string.Equals(registration.Issuer?.Host, "login.microsoftonline.com", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<IResult> CallbackAsync(
        HttpContext context,
        IEnumerable<IExternalIdentityMapper> mappers,
        ICommandHandler<CompleteExternalSignInCommand, ExternalSignInResult> completeSignIn,
        IProviderSessionChecks providerSessions,
        ClaimNames names,
        IOptions<TokenServerOptions> options,
        ILoggerFactory loggers,
        TimeProvider time,
        IReturnTargetStore returnTargets)
    {
        // A provider that answers in the fragment (response_mode=fragment) leaves nothing in the request: the browser keeps the
        // fragment to itself. A page reads it and posts it back here, same-site, so the SameSite=Lax sign-in cookie comes along
        // (a silent sign-in compares the provider's answer with that sign-in).
        if (HttpMethods.IsGet(context.Request.Method) && !context.Request.QueryString.HasValue)
        {
            return FragmentAnswer.Page(context);
        }

        var result = await context.AuthenticateAsync(OpenIddictClientAspNetCoreDefaults.AuthenticationScheme).ConfigureAwait(false);
        var returnTarget = result.Properties?.RedirectUri;
        if (returnTarget?.StartsWith(ReturnReferencePrefix, StringComparison.Ordinal) == true)
        {
            // The state carried a reference: the target it names is taken here, once. Unknown, used or expired: the sign-in starts again.
            returnTarget = await returnTargets.TakeAsync(returnTarget[ReturnReferencePrefix.Length..], context.RequestAborted).ConfigureAwait(false);
            if (returnTarget is null) return BackToLogin("/", "signin_expired");
        }
        var returnUrl = LocalOrRoot(returnTarget);

        // A silent sign-in (SilentSignIn) shows no page: whatever goes wrong, the return URL (the client's authorization
        // request, local) answers the client with an error instead of the login page.
        var silent = SilentSignIn.RequestedIn(returnUrl);
        string? signedInProvider = null;
        Guid? silentAccount = null;
        IResult Failed(string error, string? reason = null)
        {
            // A security event (AZ-3): the account only when a silent round knew it, the client only when it is configured.
            SecurityEvents.SignInFailed(
                SecurityEvents.Logger(loggers),
                silentAccount?.ToString() ?? "-",
                ClientProviders.ForReturnUrl(options.Value, returnUrl)?.ClientId ?? SecurityEvents.UnknownClient,
                signedInProvider ?? "-",
                reason ?? error,
                silent);
            return silent ? Results.Redirect(returnUrl) : BackToLogin(returnUrl, error);
        }

        if (result.Principal is not { } principal || principal.GetClaim(Claims.Private.ProviderName) is not { } provider)
        {
            // No provider in the answer: no valid sign-in state (stale, replayed or forged), logged apart from failed sign-ins.
            return Failed("provider_error", SecurityEvents.InvalidCallback);
        }

        signedInProvider = provider;

        var mapper = mappers.FirstOrDefault(candidate => candidate.Providers.Any(known => string.Equals(known.Name, provider, StringComparison.Ordinal)));
        if (mapper is null)
        {
            return Failed("provider_unknown");
        }

        // A fresh sign-in was asked for: the provider's own single sign-on session, from before, doesn't count. A provider that
        // must say when it authenticated the user (RequireAuthTime) and doesn't fails the round too.
        // Whether this was a fresh round was decided at the challenge and kept in the protected state (D36): only then is a proof
        // stamped. The return URL's own time is still checked, so a URL asking for more than the state never gets less.
        var freshMarker = silent ? null
            : result.Properties?.Items.TryGetValue(FreshSignIn.StateKey, out var marked) == true ? FreshSignIn.FromState(marked) : null;
        var requiredAfter = new[] { freshMarker, FreshSignIn.RequiredAfter(returnUrl, time.GetUtcNow()) }.Max();
        var providerAuthenticatedAt = FreshSignIn.AuthTime(principal.GetClaim(Claims.AuthenticationTime));
        var providerInfo = mapper.Providers.First(known => string.Equals(known.Name, provider, StringComparison.Ordinal));
        if (!FreshSignIn.ProviderAuthenticatedInTime(providerAuthenticatedAt, requiredAfter, providerInfo.RequireAuthTime))
        {
            return Failed(FreshSignIn.ReauthenticationRequired);
        }

        // A provider that must say when it authenticated the user (RequireAuthTime) and doesn't: refused for any round, fresh or
        // not (D37, fail closed), so no sign-in from it ever has to guess its authentication time.
        if (providerInfo.RequireAuthTime && providerAuthenticatedAt is null)
        {
            return Failed(FreshSignIn.ReauthenticationRequired);
        }

        var identity = mapper.Map(provider, principal);
        if (identity.IsFailure)
        {
            return Failed(identity.Error.Code);
        }

        var signInScheme = options.Value.SignInScheme;

        // A silent sign-in only adds to the browser's sign-in: same provider, same login there, and as old as it was (nobody
        // signed in just now, so prompt=login and max_age still ask). Anything else, such as someone else's session at the
        // provider, changes nothing here: no account is created and no one is signed in.
        DateTimeOffset? silentlySignedInAt = null;
        AuthenticationProperties? silentCookie = null;
        var current = await context.AuthenticateAsync(signInScheme).ConfigureAwait(false);
        if (silent)
        {
            if (!current.Succeeded
                || !string.Equals(SignInPrincipal.ProviderOf(current.Principal), provider, StringComparison.Ordinal)
                || !UpstreamIdentity.IsLogin(current.Principal, identity.Value.Login)
                || SignInPrincipal.SignedInAt(current.Principal, names) is not { } before
                || !Guid.TryParse(current.Principal!.FindFirst(names.Subject)?.Value, out var account))
            {
                return Failed(SilentSignIn.Refused);
            }

            // The cookie ends when the one it replaces would have: a silent round never extends the sign-in.
            (silentlySignedInAt, silentAccount) = (before, account);
            silentCookie = new AuthenticationProperties { ExpiresUtc = current.Properties?.ExpiresUtc, IsPersistent = current.Properties?.IsPersistent ?? false };
        }

        // A silent sign-in only looks the account up (ExistingAccountOnly): it never creates, claims or links one.
        var signedIn = await completeSignIn.HandleAsync(new CompleteExternalSignInCommand(identity.Value, silentAccount), context.RequestAborted).ConfigureAwait(false);
        if (signedIn.IsFailure || (silentAccount is { } expected && signedIn.Value.AccountId != expected))
        {
            return Failed(signedIn.IsFailure ? signedIn.Error.Code : SilentSignIn.Refused);
        }

        // Keep what the client being signed in to may receive of the provider's answer (its UpstreamClaims).
        // The contexts the provider reported are kept too: the authorize endpoint checks them against acr_values.
        var upstream = UpstreamIdentity.Capture(provider, identity.Value.Login, principal,
            (ClientProviders.ForReturnUrl(options.Value, returnUrl)?.UpstreamClaims ?? []).Concat(AuthenticationContexts.ProviderClaims));
        var now = time.GetUtcNow();
        var signIn = SignInPrincipal.Create(signedIn.Value.AccountId, signedIn.Value.Strength, silentlySignedInAt ?? now, names, signInScheme, provider, upstream);

        // When the user authenticated (D37): the provider's own time, not the callback's, so an answer from the provider's
        // single sign-on session renews neither max_age nor step-up. A silent round keeps the browser's value; a provider that
        // doesn't say counts as now only for a fresh round, otherwise as no fresher than the browser's sign-in to this account,
        // and as unknown without one (no auth_time, no step-up, max_age unmet).
        UpstreamIdentity.BindLogin(signIn, identity.Value.Login);
        var existing = UpstreamIdentity.ReusableAuthenticatedAt(current.Succeeded ? current.Principal : null, signIn, names, identity.Value.Login);
        SignInPrincipal.WithAuthenticatedAt(signIn, silent && existing is { } kept
            ? kept
            : SignInPrincipal.ProviderAuthenticatedAt(providerAuthenticatedAt, now, freshRound: freshMarker is not null, existing));

        // Only the answer to a fresh round the challenge asked for (its marker in the protected state), which the provider was
        // asked to make interactive (prompt=login, max_age) and whose auth_time passed above, proves a fresh sign-in, and only for
        // the request it returns to (D36). Any other callback, one the provider may have answered from its single sign-on
        // session, signs the browser in but proves nothing.
        if (freshMarker is { } freshAfter)
        {
            FreshSignIn.Stamp(signIn, freshAfter, returnUrl);
        }

        // A provider whose sessions are checked again: keep its refresh token with the session. Without one the session couldn't
        // be checked, so the sign-in doesn't count (grant this server offline_access at the provider).
        if (providerInfo.SessionCheckInterval is not null)
        {
            if (result.Properties?.GetTokenValue(OpenIddictClientAspNetCoreConstants.Tokens.RefreshToken) is not { Length: > 0 } refreshToken)
            {
                LogNoRefreshToken(loggers.CreateLogger(typeof(FederationEndpoints).FullName!), provider);
                return Failed("provider_error");
            }

            await providerSessions.KeepAsync(
                provider, SignInPrincipal.SessionId(signIn, names)!, signedIn.Value.AccountId, refreshToken, now + options.Value.LongestSessionLifetime, context.RequestAborted)
                .ConfigureAwait(false);
        }

        await context.SignInAsync(signInScheme, signIn, silentCookie).ConfigureAwait(false);

        return Results.Redirect(returnUrl);
    }

    /// <summary>Only local paths: a return URL pointing elsewhere would make sign-in an open redirect.</summary>
    internal static string LocalOrRoot(string? returnUrl) =>
        Abstractions.Http.LocalRedirect.OrRoot(returnUrl);

    /// <summary>The longest return target kept in the sign-in state as it is; longer ones keep only their path.</summary>
    internal const int MaxStateReturnLength = 400;

    /// <summary>
    /// The return target kept in the sign-in state, which goes to the provider inside the authorize URL. A long one (a page address with a long
    /// query or fragment) makes that URL too long for the provider (AADSTS90015), so over the limit only the path is kept.
    /// </summary>
    /// <summary>Whether the URL names a parameter the callback decides from, decoded as the callback decodes it (a percent-encoded name counts).</summary>
    internal static bool CarriesDecisions(string local)
    {
        var path = local.Split('#')[0];
        var query = path.IndexOf('?');
        if (query < 0) return false;
        return QueryHelpers.ParseQuery(path[(query + 1)..]).Keys.Any(key =>
            string.Equals(key, "client_id", StringComparison.OrdinalIgnoreCase) || key.StartsWith("jeffops_", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>How long a sign-in's return target is kept on the server while the sign-in is at the provider.</summary>
    internal static readonly TimeSpan ReturnTargetLifetime = TimeSpan.FromMinutes(10);

    /// <summary>Marks a state return target that is a reference to a target kept on the server; the reference follows the marker.</summary>
    internal const string ReturnReferencePrefix = "return-target:";

    /// <summary>
    /// The return target for the provider's state. A target within the limit goes as it is. A longer one that carries a decision keeps its
    /// whole text on the server (single use, minutes), and the state carries only a reference to it: the callback then decides from exactly
    /// what the client asked, and the provider sees a short state. A longer plain page keeps only its path.
    /// </summary>
    internal static async Task<string?> StateReturnTargetAsync(string local, IReturnTargetStore store, TimeProvider time, CancellationToken ct)
    {
        if (local.Length <= MaxStateReturnLength) return local;
        if (CarriesDecisions(local))
        {
            var reference = await store.SaveAsync(local, time.GetUtcNow().Add(ReturnTargetLifetime), ct).ConfigureAwait(false);
            return reference is null ? null : ReturnReferencePrefix + reference;
        }
        var cut = local.IndexOfAny(['?', '#']);
        return cut > 0 ? local[..cut] : local;
    }

    [LoggerMessage(EventId = 8834, Level = LogLevel.Warning, Message = "Provider {Provider} returned no refresh token, so its sessions can't be checked again; the sign-in was refused. Grant this server offline_access at the provider.")]
    private static partial void LogNoRefreshToken(ILogger logger, string provider);

    internal static IResult TooLong() => TypedResults.Problem(
        statusCode: StatusCodes.Status400BadRequest,
        title: "The return URL or login hint is too long.",
        detail: $"A return URL can be at most {Abstractions.Http.SignInInputLimits.MaxReturnUrlLength} characters, a login hint {Abstractions.Http.SignInInputLimits.MaxLoginHintLength}.");

    private static IResult BackToLogin(string returnUrl, string error) =>
        Results.Redirect($"{LoginPath}?returnUrl={Uri.EscapeDataString(returnUrl)}&error={Uri.EscapeDataString(error)}");
}
