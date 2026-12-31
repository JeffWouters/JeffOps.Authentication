using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace JeffOps.Authentication.Endpoints.Features.Federation;

/// <summary>
/// A sign-in's long return target, kept in the browser instead of on the server. Each sign-in gets a random nonce. The nonce goes in the
/// provider's state (after <see cref="Marker"/>), and the target is sealed with ASP.NET Data Protection (tamper-proof, bound to its
/// purpose) together with the same nonce and its expiry, in a cookie whose name is derived from the nonce. The provider's return to the
/// callback is a top-level GET, so the SameSite=Lax cookie comes along. The callback takes the target only when the nonce in its state
/// matches the nonce sealed in the cookie, and deletes the cookie: one sign-in, one use. Nothing is stored on the server.
/// </summary>
internal static class ReturnTargetCookie
{
    /// <summary>The prefix of every sign-in's cookie name; the name continues with a short hash of the nonce.</summary>
    internal const string NamePrefix = "JeffOps.SignInReturn.";

    /// <summary>The path the cookie is sent on: the sign-in start and its callback.</summary>
    internal const string Path = "/signin";

    /// <summary>What the provider's state carries before the nonce: the target is in the cookie that the nonce names.</summary>
    internal const string Marker = "return-target:";

    /// <summary>How long a sealed target may be taken.</summary>
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private const string Purpose = "JeffOps.Authentication.SignInReturnTarget.v2";
    private const int NonceBytes = 32;

    /// <summary>The most sealed characters a cookie may carry (a browser keeps about 4 KB per cookie, name and attributes included).</summary>
    private const int MaxSealedLength = 3500;

    /// <summary>A new nonce for one sign-in: 256 random bits, base64url.</summary>
    internal static string NewNonce() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(NonceBytes)).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    /// <summary>The cookie name for a nonce.</summary>
    internal static string NameFor(string nonce) =>
        NamePrefix + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(nonce)))[..16];

    /// <summary>Seals <paramref name="target"/> with <paramref name="nonce"/> into the response's cookie, until <see cref="Lifetime"/> from now.</summary>
    /// <returns>False when the sealed value is too long for a cookie: nothing is set, and the caller keeps the path only.</returns>
    internal static bool Set(HttpContext context, IDataProtectionProvider protection, TimeProvider time, string nonce, string target)
    {
        var expires = time.GetUtcNow().Add(Lifetime);
        var sealedValue = protection.CreateProtector(Purpose).Protect($"{expires.ToUnixTimeMilliseconds()}|{nonce}|{target}");
        if (sealedValue.Length > MaxSealedLength) return false;

        // One return cookie per browser: a new sign-in replaces the others (an earlier one, still at the provider, starts again). So a
        // browser can't collect cookies until its request headers are too large; the most any sign-in start adds is one cookie.
        var name = NameFor(nonce);
        foreach (var existing in context.Request.Cookies.Keys)
        {
            if (existing.StartsWith(NamePrefix, StringComparison.Ordinal) && existing != name)
            {
                context.Response.Cookies.Delete(existing, Options(context, null));
            }
        }
        context.Response.Cookies.Append(name, sealedValue, Options(context, expires));
        return true;
    }

    /// <summary>
    /// Takes the target for <paramref name="nonce"/> from the request's cookie and deletes the cookie. Null when there is no such cookie,
    /// it was changed, it was sealed for another sign-in, or it has expired: the sign-in then starts again.
    /// </summary>
    internal static string? Take(HttpContext context, IDataProtectionProvider protection, TimeProvider time, string nonce)
    {
        var name = NameFor(nonce);
        if (!context.Request.Cookies.TryGetValue(name, out var sealedValue) || string.IsNullOrEmpty(sealedValue)) return null;
        context.Response.Cookies.Delete(name, Options(context, null));
        if (sealedValue.Length > MaxSealedLength) return null;

        string plain;
        try
        {
            plain = protection.CreateProtector(Purpose).Unprotect(sealedValue);
        }
        catch (CryptographicException)
        {
            return null;
        }

        var first = plain.IndexOf('|');
        var second = first < 0 ? -1 : plain.IndexOf('|', first + 1);
        if (second < 0 || !long.TryParse(plain.AsSpan(0, first), out var expiresMs)) return null;
        if (expiresMs <= time.GetUtcNow().ToUnixTimeMilliseconds()) return null;
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(plain[(first + 1)..second]), Encoding.UTF8.GetBytes(nonce))) return null;
        return plain[(second + 1)..];
    }

    private static CookieOptions Options(HttpContext context, DateTimeOffset? expires) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Lax,
        Path = context.Request.PathBase.Value + Path,
        Expires = expires,
        IsEssential = true,
    };
}
