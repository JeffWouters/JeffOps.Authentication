using System.Threading.RateLimiting;
using JeffOps.Authentication.Abstractions.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace JeffOps.Security.AspNetCore;

/// <summary>A host's global per-client-address rate limit, for <c>UseRateLimiter</c>.</summary>
public static class AddressRateLimiterExtensions
{
    /// <summary>
    /// Limits every request to <paramref name="permitsPerMinute"/> a minute per client address (an IPv6 client by its /64,
    /// <see cref="ClientAddressPartition"/>), refused with 429. Only a <c>GET</c> of exactly one of <paramref name="probes"/>
    /// (health probes) goes unlimited: not a POST to it, nor a path below it. Pair with <c>app.UseRateLimiter()</c>, after
    /// forwarded headers (the client address) and before anything reads a request body.
    /// </summary>
    public static IServiceCollection AddJeffOpsAddressRateLimiter(this IServiceCollection services, int permitsPerMinute, params string[] probes)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(probes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(permitsPerMinute);

        var exempt = probes.Select(probe => new PathString(probe)).ToArray();
        return services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
                IsProbe(context.Request, exempt)
                    ? RateLimitPartition.GetNoLimiter("probes")
                    : RateLimitPartition.GetTokenBucketLimiter(ClientAddressPartition.Key(context.Connection.RemoteIpAddress), _ => new TokenBucketRateLimiterOptions
                    {
                        TokenLimit = permitsPerMinute,
                        TokensPerPeriod = permitsPerMinute,
                        ReplenishmentPeriod = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                    }));
        });
    }

    private static bool IsProbe(HttpRequest request, PathString[] probes) =>
        HttpMethods.IsGet(request.Method) && probes.Any(probe => request.Path.Equals(probe, StringComparison.OrdinalIgnoreCase));
}
