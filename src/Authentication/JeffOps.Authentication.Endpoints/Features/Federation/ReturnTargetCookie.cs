using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace JeffOps.Authentication.Endpoints.Features.Federation;

/// <summary>
/// A sign-in's long return target, kept in the browser instead of on the server. The target is sealed with ASP.NET Data Protection
/// (tamper-proof, bound to its purpose) with its expiry inside, and set as an HttpOnly, Secure, SameSite=Lax cookie on the sign-in
/// path. The provider's return to the callback is a top-level GET, so the Lax cookie comes along. Nothing is stored on the server and
/// no shared table can be filled. Taking the target deletes the cookie, so the callback uses it once.
/// </summary>
internal static class ReturnTargetCookie
{
    /// <summary>The cookie's name.</summary>
    internal const string Name = "JeffOps.SignInReturn";

    /// <summary>The path the cookie is sent on: the sign-in start and its callback.</summary>
    internal const string Path = "/signin";

    /// <summary>What the provider's state carries in place of the target: the target is in the cookie.</summary>
    internal const string Marker = "return-target";

    /// <summary>How long a sealed target may be taken.</summary>
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private const string Purpose = "JeffOps.Authentication.SignInReturnTarget.v1";

    /// <summary>Seals <paramref name="target"/> into the response's cookie, until <see cref="Lifetime"/> from now.</summary>
    internal static void Set(HttpContext context, IDataProtectionProvider protection, TimeProvider time, string target)
    {
        var expires = time.GetUtcNow().Add(Lifetime);
        var sealedValue = protection.CreateProtector(Purpose).Protect($"{expires.ToUnixTimeMilliseconds()}|{target}");
        context.Response.Cookies.Append(Name, sealedValue, Options(expires));
    }

    /// <summary>
    /// Takes the target from the request's cookie and deletes the cookie. Null when there is no cookie, it was changed, or it has
    /// expired: the sign-in then starts again.
    /// </summary>
    internal static string? Take(HttpContext context, IDataProtectionProvider protection, TimeProvider time)
    {
        if (!context.Request.Cookies.TryGetValue(Name, out var sealedValue) || string.IsNullOrEmpty(sealedValue)) return null;
        context.Response.Cookies.Delete(Name, Options(null));
        if (sealedValue.Length > 4096) return null;

        string plain;
        try
        {
            plain = protection.CreateProtector(Purpose).Unprotect(sealedValue);
        }
        catch (CryptographicException)
        {
            return null;
        }

        var bar = plain.IndexOf('|');
        if (bar <= 0 || !long.TryParse(plain.AsSpan(0, bar), out var expiresMs)) return null;
        if (expiresMs <= time.GetUtcNow().ToUnixTimeMilliseconds()) return null;
        return plain[(bar + 1)..];
    }

    private static CookieOptions Options(DateTimeOffset? expires) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Lax,
        Path = Path,
        Expires = expires,
        IsEssential = true,
    };
}
