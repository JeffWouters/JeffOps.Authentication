using System.Globalization;
using JeffOps.Authentication.Abstractions.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace JeffOps.Authentication.LocalAccounts.Endpoints;

/// <summary>
/// Rate limits of the local-account endpoints (docs/DESIGN.md D28, <see cref="RateLimitOptions"/>): sign-in attempts per
/// client address and per account, so passwords can't be sprayed across accounts nor the server kept busy hashing; and
/// requests that send mail per address and per recipient, so nobody's inbox can be flooded through this server.
/// </summary>
internal static class LocalAccountRateLimits
{
    /// <summary>Counts a sign-in attempt: per client address, and per account when the form names one.</summary>
    public static RouteHandlerBuilder SignInLimited(this RouteHandlerBuilder builder, Func<HttpContext, IResult>? whenLimited = null) =>
        builder.AddEndpointFilter(async (context, next) => await CheckAsync(context, mail: false, whenLimited).ConfigureAwait(false) ?? await next(context).ConfigureAwait(false));

    /// <summary>Counts a request that sends mail: per client address, and per recipient when the request names one.</summary>
    public static RouteHandlerBuilder MailLimited(this RouteHandlerBuilder builder) =>
        builder.AddEndpointFilter(async (context, next) => await CheckAsync(context, mail: true, whenLimited: null).ConfigureAwait(false) ?? await next(context).ConfigureAwait(false));

    private static async ValueTask<IResult?> CheckAsync(EndpointFilterInvocationContext context, bool mail, Func<HttpContext, IResult>? whenLimited)
    {
        var http = context.HttpContext;
        var options = http.RequestServices.GetRequiredService<IOptions<RateLimitOptions>>().Value;
        var limiter = http.RequestServices.GetRequiredService<RequestRateLimiter>();
        var address = ClientAddressPartition.Key(http.Connection.RemoteIpAddress);
        var (perAddress, addressKind, perEmail, emailKind) = mail
            ? (options.MailPerAddress, "mail-address", options.MailPerRecipient, "mail-recipient")
            : (options.SignInPerAddress, "signin-address", options.SignInPerAccount, "signin-account");

        // The address first, before the body is read: a malformed request costs a permit like any other.
        var wait = TimeSpan.Zero;
        if (options.Enabled && !limiter.TryAcquire(perAddress, RateLimitPartitions.For(addressKind, address), out wait))
        {
            return await LimitedAsync(http, wait, whenLimited).ConfigureAwait(false);
        }

        // A form that can't be read is the client's mistake (400, or 413), with the limits on or off; a client that went
        // away gets no answer. Unhandled, it is a 500 with a stack trace in the log for every request.
        var (email, unreadable) = await EmailOfAsync(context).ConfigureAwait(false);
        if (unreadable is { } status)
        {
            return status == Aborted ? Results.Empty : Results.StatusCode(status);
        }

        if (!options.Enabled || email is null || limiter.TryAcquire(perEmail, RateLimitPartitions.For(emailKind, email), out wait))
        {
            return null;
        }

        return await LimitedAsync(http, wait, whenLimited).ConfigureAwait(false);
    }

    /// <summary>The 429, or the endpoint's own answer to it when it has one and the form (which it may read) can be read.</summary>
    private static async ValueTask<IResult> LimitedAsync(HttpContext http, TimeSpan wait, Func<HttpContext, IResult>? whenLimited)
    {
        http.Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        return whenLimited is not null && (await ReadFormAsync(http.Request).ConfigureAwait(false)).Unreadable is null
            ? whenLimited(http)
            : Results.Text("Too many requests. Try again later.", "text/plain", statusCode: StatusCodes.Status429TooManyRequests);
    }

    /// <summary>
    /// The email address the request is about (JSON body or form), lowercased; null when it names none. Or the status to
    /// refuse the request with when its form can't be read (<see cref="Aborted"/>: the client went away).
    /// </summary>
    private static async ValueTask<(string? Email, int? Unreadable)> EmailOfAsync(EndpointFilterInvocationContext context)
    {
        var email = context.Arguments.OfType<RegisterRequest>().FirstOrDefault()?.Email
            ?? context.Arguments.OfType<EmailRequest>().FirstOrDefault()?.Email;
        if (email is null)
        {
            var (form, unreadable) = await ReadFormAsync(context.HttpContext.Request).ConfigureAwait(false);
            if (unreadable is not null)
            {
                return (null, unreadable);
            }

            email = form?["email"].ToString();
        }

        return (string.IsNullOrWhiteSpace(email) ? null : email.Trim().ToLowerInvariant(), null);
    }

    private const int Aborted = 0;

    /// <summary>
    /// The request's form (null when it has none), or the status to refuse it with when it can't be read. Only the read
    /// itself is guarded: an <see cref="IOException"/> here is a body cut off, not a failure elsewhere.
    /// </summary>
    private static async ValueTask<(IFormCollection? Form, int? Unreadable)> ReadFormAsync(HttpRequest request)
    {
        if (!request.HasFormContentType)
        {
            return (null, null);
        }

        var aborted = request.HttpContext.RequestAborted;
        try
        {
            return (await request.ReadFormAsync(aborted).ConfigureAwait(false), null);
        }
        catch (Exception exception) when (aborted.IsCancellationRequested && exception is OperationCanceledException or IOException)
        {
            return (null, Aborted);
        }
        catch (BadHttpRequestException exception)
        {
            return (null, exception.StatusCode);
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException)
        {
            return (null, StatusCodes.Status400BadRequest);
        }
    }
}