using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Application.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace JeffOps.Authentication.KeyVault;

/// <summary>Key Vault signing. Bound from <see cref="SectionName"/>.</summary>
public sealed class KeyVaultSigningOptions
{
    /// <summary>The configuration section the options bind from.</summary>
    public const string SectionName = "JeffOps:TokenServer:KeyVault";

    /// <summary>The vault or Managed HSM URL.</summary>
    [Required]
    public Uri? VaultUri { get; set; }

    /// <summary>The RSA key to sign with. Rotate it in Key Vault (for example with a rotation policy).</summary>
    [Required]
    public string? KeyName { get; set; }

    /// <summary>How often to check for a new key version, and for a published one whose activation time has passed.</summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How long after Key Vault created a version it starts signing; until then it is only published and the version before
    /// it signs. At least twice <see cref="RefreshInterval"/> (every replica has looked twice) plus the time products cache
    /// the key set. Default: one hour.
    /// </summary>
    public TimeSpan ActivationDelay { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// How long a version stays published after its successor started signing: longer than any token it signed lives (refresh
    /// tokens: the longest session lifetime). Default: 7 days.
    /// </summary>
    public TimeSpan Overlap { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// The client id of a user-assigned managed identity to reach the vault with, when no <see cref="TokenCredential"/> is
    /// registered. Null: the <c>AZURE_CLIENT_ID</c> setting (as Azure.Identity reads it), else the system-assigned identity.
    /// </summary>
    public string? ManagedIdentityClientId { get; set; }
}

/// <summary>Registers Azure Key Vault as the source of token signing keys.</summary>
public static class KeyVaultSigningExtensions
{
    /// <summary>
    /// Signs tokens with an RSA key in Azure Key Vault or Managed HSM: the private key never leaves the vault. Uses the
    /// registered <see cref="TokenCredential"/>; without one, a <see cref="ManagedIdentityCredential"/> (see
    /// <see cref="KeyVaultSigningOptions.ManagedIdentityClientId"/>), or <see cref="DefaultAzureCredential"/> in Development
    /// only, so a production host never signs with whatever developer or environment credential happens to be around. A new
    /// key version is picked up without a restart; the previous version stays published so its tokens keep validating.
    /// </summary>
    public static AuthenticationBuilder AddKeyVaultSigning(this AuthenticationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services.AddOptions<KeyVaultSigningOptions>()
            .Bind(builder.Configuration.GetSection(KeyVaultSigningOptions.SectionName))
            .ValidateDataAnnotations()
            .Validate(settings => settings.RefreshInterval > TimeSpan.Zero && settings.ActivationDelay >= 2 * settings.RefreshInterval,
                "KeyVault:ActivationDelay must be at least twice KeyVault:RefreshInterval, so every replica publishes a new version before it signs.")
            .Validate<IOptions<Application.TokenServerOptions>>(
                (settings, server) => settings.Overlap > server.Value.LongestSessionLifetime,
                "KeyVault:Overlap must be longer than the longest session lifetime, so a version stays published while tokens it signed live.")
            .ValidateOnStart();
        builder.Services.AddSingleton<KeyVaultKeyProvider>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<KeyVaultKeyProvider>());
        builder.Services.AddSingleton<ITokenKeyProvider>(provider => provider.GetRequiredService<KeyVaultKeyProvider>());
        return builder.UseSigningKeyProvider<KeyVaultKeyProvider>();
    }
}

/// <summary>
/// Publishes the enabled versions of the Key Vault key that sign, will sign, or signed within the overlap, and signs remotely, publish first and sign later: a new
/// version signs only <see cref="KeyVaultSigningOptions.ActivationDelay"/> after Key Vault created it, so every replica and
/// every product's key-set cache has it before the first token it signs (AUTHN-9). Until then the version before it signs.
/// </summary>
internal sealed partial class KeyVaultKeyProvider(
    IOptions<KeyVaultSigningOptions> options,
    IServiceProvider services,
    TimeProvider time,
    ILogger<KeyVaultKeyProvider> logger) : BackgroundService, ITokenKeyProvider
{
    private readonly Lock _gate = new();
    private IReadOnlyList<SigningKey>? _keys;
    private string? _signer;
    private IKeyVersions? _versions;

    public event EventHandler? KeysChanged;

    public IReadOnlyList<SigningKey> GetSigningKeys()
    {
        lock (_gate)
        {
            if (_keys is null)
            {
                _keys = Load(previous: []);
                _signer = Signer(_keys, time.GetUtcNow());
                LogNewVersion(logger, _signer ?? string.Empty);
                WarnIfEarly(_keys, _signer);
            }

            return _keys;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(options.Value.RefreshInterval, time);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                Refresh();
            }
#pragma warning disable CA1031 // A failed check is logged and retried; the current key keeps signing.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogRefreshFailed(logger, exception);
            }
        }
    }

    /// <summary>
    /// Reads the versions again; notifies listeners when the published set changed or a new version's activation time has
    /// passed (nothing in the vault changes then, only the clock tells).
    /// </summary>
    internal void Refresh()
    {
        bool changed;
        lock (_gate)
        {
            var current = _keys ?? [];
            var latest = Load(previous: current);
            var signer = Signer(latest, time.GetUtcNow());
            changed = _keys is null
                || !latest.Select(key => key.KeyId).SequenceEqual(current.Select(key => key.KeyId), StringComparer.Ordinal)
                || signer != _signer;
            if (changed)
            {
                if (latest.FirstOrDefault()?.KeyId is { } newest && !current.Any(key => key.KeyId == newest))
                {
                    LogPublished(logger, newest, latest[0].ActivatesAt);
                }

                if (signer != _signer && signer is not null)
                {
                    LogNewVersion(logger, signer);
                    WarnIfEarly(latest, signer);
                }

                _keys = latest;
                _signer = signer;
            }
        }

        if (changed)
        {
            KeysChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    /// <summary>The key that signs now: the newest active one, else the oldest published (as the server picks it).</summary>
    internal static string? Signer(IReadOnlyList<SigningKey> newestFirst, DateTimeOffset now) =>
        (newestFirst.FirstOrDefault(key => key.ActivatesAt <= now) ?? newestFirst.LastOrDefault())?.KeyId;

    /// <summary>
    /// A signer whose activation time hasn't passed signs only because no other version can (the others were disabled, or
    /// this is the first): products that fetched the key set before it was published refuse its tokens until they fetch again.
    /// </summary>
    private void WarnIfEarly(IReadOnlyList<SigningKey> keys, string? signer)
    {
        if (keys.FirstOrDefault(key => key.KeyId == signer) is { } signing && signing.ActivatesAt > time.GetUtcNow())
        {
            LogEarlySigner(logger, signing.KeyId, signing.ActivatesAt);
        }
    }

    /// <summary>
    /// The versions that can sign now (enabled, within their validity), newest first: those not active yet, the one that signs,
    /// and older ones whose successor started signing less than <see cref="KeyVaultSigningOptions.Overlap"/> ago, so every
    /// token they signed still validates however quickly the key was rotated. A version keeps the key already opened for it;
    /// a new one is opened once.
    /// </summary>
    private List<SigningKey> Load(IReadOnlyList<SigningKey> previous)
    {
        var settings = options.Value;
        _versions ??= services.GetService<IKeyVersions>() ?? new KeyVaultVersions(settings, Credential(services, settings));
        var now = time.GetUtcNow();
        DateTimeOffset ActivatesAt(KeyVersion version) => version.CreatedOn is { } created ? created + settings.ActivationDelay : DateTimeOffset.MinValue;
        var usable = _versions.List()
            .Where(version => version.Enabled && (version.NotBefore is not { } from || from <= now) && (version.ExpiresOn is not { } until || until > now))
            .OrderByDescending(version => version.CreatedOn ?? DateTimeOffset.MinValue)
            .ToList();
        if (usable.Count == 0)
        {
            throw new InvalidOperationException($"Key Vault key '{settings.KeyName}' has no enabled version that can sign now.");
        }

        var signer = usable.FindIndex(version => ActivatesAt(version) <= now) is >= 0 and var index ? index : usable.Count - 1;
        var published = usable.Take(signer + 1).ToList();
        for (var older = signer + 1; older < usable.Count && now - ActivatesAt(usable[older - 1]) < settings.Overlap; older++)
        {
            published.Add(usable[older]);
        }

        return [.. published.Select(version => previous.FirstOrDefault(key => key.KeyId == version.Version)
            ?? _versions.Open(version.Version, ActivatesAt(version)))];
    }

    /// <summary>The registered credential; else a managed identity, or the developer credential chain in Development only.</summary>
    internal static TokenCredential Credential(IServiceProvider services, KeyVaultSigningOptions settings)
    {
        if (services.GetService<TokenCredential>() is { } registered)
        {
            return registered;
        }

        if (services.GetService<IHostEnvironment>()?.IsDevelopment() == true)
        {
            return new DefaultAzureCredential();
        }

        return new ManagedIdentityCredential(ManagedIdentityClientId(services, settings) is { } clientId
            ? ManagedIdentityId.FromUserAssignedClientId(clientId)
            : ManagedIdentityId.SystemAssigned);
    }

    /// <summary>The user-assigned identity to use: the configured one, else <c>AZURE_CLIENT_ID</c>; null for the system-assigned one.</summary>
    internal static string? ManagedIdentityClientId(IServiceProvider services, KeyVaultSigningOptions settings) =>
        !string.IsNullOrWhiteSpace(settings.ManagedIdentityClientId) ? settings.ManagedIdentityClientId
        : services.GetService<Microsoft.Extensions.Configuration.IConfiguration>()?["AZURE_CLIENT_ID"] is { Length: > 0 } fromEnvironment ? fromEnvironment
        : null;

    [LoggerMessage(EventId = 8401, Level = LogLevel.Information, Message = "Signing with Key Vault key version {KeyId}.")]
    private static partial void LogNewVersion(ILogger logger, string keyId);

    [LoggerMessage(EventId = 8402, Level = LogLevel.Warning, Message = "Checking Key Vault for a new signing key version failed; the current version keeps signing.")]
    private static partial void LogRefreshFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 8404, Level = LogLevel.Warning, Message = "Key Vault key version {KeyId} signs before its activation time {ActivatesAt:o}: no other enabled version can. Products that fetched the key set before it was published refuse its tokens until they fetch again.")]
    private static partial void LogEarlySigner(ILogger logger, string keyId, DateTimeOffset activatesAt);

    [LoggerMessage(EventId = 8403, Level = LogLevel.Information, Message = "Published Key Vault key version {KeyId}; it signs from {ActivatesAt:o}.")]
    private static partial void LogPublished(ILogger logger, string keyId, DateTimeOffset activatesAt);
}

/// <summary>A version of the signing key as Key Vault lists it.</summary>
internal sealed record KeyVersion(string Version, DateTimeOffset? CreatedOn, bool Enabled, DateTimeOffset? NotBefore = null, DateTimeOffset? ExpiresOn = null);

/// <summary>The signing key's versions: Key Vault in production, a fake in tests.</summary>
internal interface IKeyVersions
{
    /// <summary>Every version of the key.</summary>
    IReadOnlyList<KeyVersion> List();

    /// <summary>The version <paramref name="version"/> as a signing key that starts signing at <paramref name="activatesAt"/>.</summary>
    SigningKey Open(string version, DateTimeOffset activatesAt);
}

/// <summary>Lists the key's versions and opens one with its public key local and signing in the vault.</summary>
internal sealed class KeyVaultVersions(KeyVaultSigningOptions settings, TokenCredential credential) : IKeyVersions
{
    private readonly KeyClient _client = new(settings.VaultUri, credential);

    public IReadOnlyList<KeyVersion> List() =>
        [.. _client.GetPropertiesOfKeyVersions(settings.KeyName).Select(properties => new KeyVersion(
            properties.Version, properties.CreatedOn, properties.Enabled == true, properties.NotBefore, properties.ExpiresOn))];

    public SigningKey Open(string version, DateTimeOffset activatesAt)
    {
        KeyVaultKey key = _client.GetKey(settings.KeyName, version);
        var publicKey = key.Key.ToRSA(includePrivateParameters: false);
        return new SigningKey(version, new RemoteRsa(publicKey, new CryptographyClient(key.Id, credential)), activatesAt);
    }
}

/// <summary>
/// An RSA key whose public half is local and whose signing happens in Key Vault. Token signing needs nothing else; every
/// operation that would need the private key locally refuses.
/// </summary>
internal sealed class RemoteRsa : RSA
{
    private readonly RSA _publicKey;
    private readonly CryptographyClient _client;

    public RemoteRsa(RSA publicKey, CryptographyClient client)
    {
        _publicKey = publicKey;
        _client = client;
        KeySizeValue = publicKey.KeySize;
        LegalKeySizesValue = [new KeySizes(publicKey.KeySize, publicKey.KeySize, 0)];
    }

    public override RSAParameters ExportParameters(bool includePrivateParameters) =>
        includePrivateParameters
            ? throw new CryptographicException("The private key stays in Key Vault.")
            : _publicKey.ExportParameters(false);

    public override void ImportParameters(RSAParameters parameters) =>
        throw new NotSupportedException("A Key Vault key can't be replaced locally.");

    public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(hash);
        ArgumentNullException.ThrowIfNull(padding);

        var algorithm = (hashAlgorithm.Name, padding.Mode) switch
        {
            ("SHA256", RSASignaturePaddingMode.Pkcs1) => Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm.RS256,
            ("SHA384", RSASignaturePaddingMode.Pkcs1) => Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm.RS384,
            ("SHA512", RSASignaturePaddingMode.Pkcs1) => Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm.RS512,
            ("SHA256", RSASignaturePaddingMode.Pss) => Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm.PS256,
            ("SHA384", RSASignaturePaddingMode.Pss) => Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm.PS384,
            ("SHA512", RSASignaturePaddingMode.Pss) => Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm.PS512,
            _ => throw new CryptographicException($"Unsupported signature algorithm {hashAlgorithm.Name}/{padding.Mode}."),
        };

        return _client.Sign(algorithm, hash).Signature;
    }

    public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) =>
        _publicKey.VerifyHash(hash, signature, hashAlgorithm, padding);

    public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding) =>
        throw new NotSupportedException("Key Vault signing keys are not used for decryption.");

    public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding) => _publicKey.Encrypt(data, padding);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _publicKey.Dispose();
        }

        base.Dispose(disposing);
    }
}
