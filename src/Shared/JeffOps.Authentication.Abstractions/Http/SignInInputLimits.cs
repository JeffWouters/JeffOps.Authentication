namespace JeffOps.Authentication.Abstractions.Http;

/// <summary>
/// Bounds on what an anonymous caller can hand the sign-in routes to keep. A sign-in at an upstream provider stores its return
/// URL and login hint (in the OpenIddict client's state token) until it completes or expires, so the routes that start one
/// (<c>signin/{provider}</c>, home realm discovery, and the authorize endpoint that sends a user there) refuse longer values
/// with 400 before anything is stored (docs/DESIGN.md D32).
/// </summary>
public static class SignInInputLimits
{
    /// <summary>The longest return URL, in characters. An authorization request with its PKCE challenge, nonce and state fits.</summary>
    public const int MaxReturnUrlLength = 2048;

    /// <summary>The longest login hint (an email address, at most 254 characters), in characters.</summary>
    public const int MaxLoginHintLength = 256;

    /// <summary>Whether <paramref name="returnUrl"/> and <paramref name="loginHint"/> are within the bounds; null ones are.</summary>
    public static bool Allows(string? returnUrl, string? loginHint) =>
        (returnUrl is null || returnUrl.Length <= MaxReturnUrlLength) && (loginHint is null || loginHint.Length <= MaxLoginHintLength);
}
