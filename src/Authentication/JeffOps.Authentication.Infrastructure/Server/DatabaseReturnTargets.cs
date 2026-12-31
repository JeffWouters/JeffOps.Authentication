using System.Security.Cryptography;
using JeffOps.Authentication.Abstractions.Http;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>A sign-in's return target kept while the sign-in is at an upstream provider.</summary>
public sealed class ReturnTargetEntry
{
    /// <summary>Keeps <paramref name="id"/> and <paramref name="target"/> until <paramref name="expiresAtUnixMs"/>.</summary>
    public ReturnTargetEntry(string id, string target, long expiresAtUnixMs)
    {
        Id = id;
        Target = target;
        ExpiresAtUnixMs = expiresAtUnixMs;
    }

    private ReturnTargetEntry()
    {
    }

    /// <summary>The reference (256 random bits, base64url). It names the entry; it is not the target.</summary>
    public string Id { get; private set; } = string.Empty;

    /// <summary>The local return path, as it was checked when the sign-in started (including its decision parameters).</summary>
    public string Target { get; private set; } = string.Empty;

    /// <summary>When the entry may go, in Unix milliseconds.</summary>
    public long ExpiresAtUnixMs { get; private set; }
}

/// <summary>
/// The sign-in's <see cref="IReturnTargetStore"/>, in the database shared by every replica. Save inserts one row. Take deletes the row
/// with a single conditional statement and returns the target only when that statement removed it, so of two callbacks taking the same
/// reference, one wins and the other finds nothing. Expired rows are pruned by <see cref="StoreMaintenance"/>; an expired row is never
/// returned, even before it is pruned.
/// </summary>
internal sealed class DatabaseReturnTargets(IServiceScopeFactory scopes, TimeProvider time) : IReturnTargetStore
{
    private const int ReferenceBytes = 32;

    /// <summary>The most unexpired targets kept at once, across every address: a bound on what anonymous sign-ins can store.</summary>
    internal const int MaxOutstanding = 10_000;

    public async ValueTask<string?> SaveAsync(string target, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(target);
        if (target.Length > Abstractions.Http.SignInInputLimits.MaxReturnUrlLength) return null;
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
        if (await db.ReturnTargets.CountAsync(entry => entry.ExpiresAtUnixMs > now, cancellationToken).ConfigureAwait(false) >= MaxOutstanding)
        {
            return null;
        }

        var id = Convert.ToBase64String(RandomNumberGenerator.GetBytes(ReferenceBytes))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        db.ReturnTargets.Add(new ReturnTargetEntry(id, target, expiresAt.ToUnixTimeMilliseconds()));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return id;
    }

    public async ValueTask<string?> TakeAsync(string reference, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(reference) || reference.Length > 64) return null;
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();

        var target = await db.ReturnTargets
            .Where(entry => entry.Id == reference && entry.ExpiresAtUnixMs > now)
            .Select(entry => entry.Target)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (target is null) return null;

        // The delete is the single use: only the request whose delete removes the row gets the target.
        var removed = await db.ReturnTargets
            .Where(entry => entry.Id == reference)
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return removed == 1 ? target : null;
    }
}
