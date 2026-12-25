using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Infrastructure.Keys;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Puts the provider's keys into OpenIddict: every published signing key (JWKS), with the active signer first so it signs,
/// and the database encryption keys. Re-runs whenever <see cref="ITokenKeyProvider.KeysChanged"/> fires (I4).
/// </summary>
internal sealed partial class ServerCredentialsSetup(
    ITokenKeyProvider signing,
    DatabaseKeyStore encryption,
    TimeProvider time,
    Microsoft.Extensions.Hosting.IHostApplicationLifetime lifetime,
    Microsoft.Extensions.Logging.ILogger<ServerCredentialsSetup> logger)
    : IConfigureOptions<OpenIddictServerOptions>
{
    /// <summary>The most signing credentials the server takes: each is tried when a token's key id is unknown, and published.</summary>
    internal const int MaxSigningCredentials = 16;

    public void Configure(OpenIddictServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var now = time.GetUtcNow();
        var keys = signing.GetSigningKeys();
        var active = keys.FirstOrDefault(key => key.ActivatesAt <= now) ?? keys.LastOrDefault()
            ?? throw new InvalidOperationException("The token key provider returned no signing keys.");

        // OpenIddict signs with the first signing credential; the others stay published for validation.
        foreach (var key in keys.Where(key => key != active).Prepend(active))
        {
            options.SigningCredentials.Add(new SigningCredentials(new RsaSecurityKey(key.Key) { KeyId = key.KeyId }, SecurityAlgorithms.RsaSha256));
        }

        // The database's former signing keys (another provider signs, or they are due to retire), after the signer, for
        // validation only: their public half alone, so nothing can sign with them.
        foreach (var key in encryption.GetRetiringSigningKeys())
        {
            options.SigningCredentials.Add(new SigningCredentials(
                new RsaSecurityKey(key.Key.ExportParameters(includePrivateParameters: false)) { KeyId = key.KeyId }, SecurityAlgorithms.RsaSha256));
        }

        if (options.SigningCredentials.Count > MaxSigningCredentials)
        {
            // At start a misconfiguration: refuse to start. Later (keys piled up while running) keep serving with the newest
            // ones, the signer first, and say so.
            if (!lifetime.ApplicationStarted.IsCancellationRequested)
            {
                throw new InvalidOperationException(
                    $"{options.SigningCredentials.Count} signing keys are published; at most {MaxSigningCredentials} are allowed. Disable or retire old key versions.");
            }

            LogTooManyKeys(logger, options.SigningCredentials.Count, MaxSigningCredentials);
            var kept = options.SigningCredentials.Take(MaxSigningCredentials).ToList();
            options.SigningCredentials.Clear();
            foreach (var credential in kept)
            {
                options.SigningCredentials.Add(credential);
            }
        }

        foreach (var key in encryption.GetEncryptionKeys())
        {
            options.EncryptionCredentials.Add(new EncryptingCredentials(
                new RsaSecurityKey(key), SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512));
        }
    }

    [Microsoft.Extensions.Logging.LoggerMessage(EventId = 8208, Level = Microsoft.Extensions.Logging.LogLevel.Error,
        Message = "{Count} signing keys would be published; only the first {Max} are. Disable or retire old key versions.")]
    private static partial void LogTooManyKeys(Microsoft.Extensions.Logging.ILogger logger, int count, int max);
}

/// <summary>
/// Builds the server's credentials at start, so a key set <see cref="ServerCredentialsSetup"/> refuses fails the start. The
/// signing keys are loaded first without blocking a thread (Key Vault is read here, not on the first request).
/// </summary>
internal sealed class ServerCredentialsCheck(ITokenKeyProvider signing, IOptionsMonitor<OpenIddictServerOptions> server) : Microsoft.Extensions.Hosting.IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await signing.LoadAsync(cancellationToken).ConfigureAwait(false);
        _ = server.CurrentValue;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>
/// Invalidates cached options when the keys change, so the next request rebuilds them: the server's credentials, and the
/// local validation that copies them. Listens to the database store as well when another provider signs: the encryption key
/// rotates there (AUTHN-11).
/// </summary>
internal sealed class KeysChangeTokenSource<TOptions> : IOptionsChangeTokenSource<TOptions>, IDisposable
{
    private readonly ITokenKeyProvider _provider;
    private readonly DatabaseKeyStore? _store;
    private CancellationTokenSource _changed = new();

    public KeysChangeTokenSource(ITokenKeyProvider provider, DatabaseKeyStore store)
    {
        _provider = provider;
        _provider.KeysChanged += OnKeysChanged;
        if (!ReferenceEquals(provider, store))
        {
            _store = store;
            _store.KeysChanged += OnKeysChanged;
        }
    }

    public string? Name => Options.DefaultName;

    public IChangeToken GetChangeToken() => new CancellationChangeToken(_changed.Token);

    public void Dispose()
    {
        _provider.KeysChanged -= OnKeysChanged;
        if (_store is not null)
        {
            _store.KeysChanged -= OnKeysChanged;
        }

        _changed.Dispose();
    }

    private void OnKeysChanged(object? sender, EventArgs e)
    {
        var previous = Interlocked.Exchange(ref _changed, new CancellationTokenSource());
        previous.Cancel();
        previous.Dispose();
    }
}
