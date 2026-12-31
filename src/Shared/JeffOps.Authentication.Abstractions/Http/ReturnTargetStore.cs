namespace JeffOps.Authentication.Abstractions.Http;

/// <summary>
/// Keeps a sign-in's return target on the server while the sign-in is at an upstream provider, so only a short reference travels in the
/// provider's authorize URL (a long target made that URL too long for the provider, AADSTS90015). A reference is single-use: it is taken
/// once, and a second take, or a take after its time, finds nothing.
/// </summary>
public interface IReturnTargetStore
{
    /// <summary>
    /// Keeps <paramref name="target"/> until <paramref name="expiresAt"/> and returns the reference that names it; null when the store
    /// refuses (a target over the input limit, or the store is full of unexpired targets).
    /// </summary>
    ValueTask<string?> SaveAsync(string target, DateTimeOffset expiresAt, CancellationToken cancellationToken);

    /// <summary>Returns the target the reference names, and removes it so it can't be taken again; null when unknown, used or expired.</summary>
    ValueTask<string?> TakeAsync(string reference, CancellationToken cancellationToken);
}
