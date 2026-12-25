namespace JeffOps.Authentication.Application.Sessions;

/// <summary>
/// <c>email_verified</c> next to <c>email</c> in every token for a user (AUTHN-18): whether the address was verified here
/// or by the provider that vouched for it. Products never authorize or match accounts on an e-mail address, and on an
/// unverified one not even for display without saying so.
/// </summary>
public static class EmailVerifiedClaim
{
    /// <summary>The claim type (OpenID Connect Core 5.1).</summary>
    public const string Type = "email_verified";

    /// <summary>The claim's value for <paramref name="verified"/>.</summary>
    public static string Value(bool verified) => verified ? "true" : "false";
}
