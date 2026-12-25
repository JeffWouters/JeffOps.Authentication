using System.Security.Cryptography;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Domain.Keys;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace JeffOps.Authentication.Infrastructure.Keys;

/// <summary>Signing-key settings. Bound from <c>JeffOps:TokenServer:SigningKeys</c>.</summary>
public sealed class SigningKeyOptions
{
    /// <summary>The configuration section the options bind from.</summary>
    public const string SectionName = "JeffOps:TokenServer:SigningKeys";

    /// <summary>The size in bits of newly created RSA keys. Default: 2048.</summary>
    public int RsaKeySize { get; set; } = 2048;

    /// <summary>Rotate database signing keys. On by default.</summary>
    public bool RotationEnabled { get; set; } = true;

    /// <summary>How old the signing key may get before a successor is created. Default: 30 days.</summary>
    public TimeSpan RotationInterval { get; set; } = TimeSpan.FromDays(30);

    /// <summary>
    /// How long a replaced key stays published after it stopped signing, and how long a replaced encryption key still decrypts
    /// after it stopped encrypting; must exceed the longest token lifetime (refresh tokens: the longest session lifetime).
    /// </summary>
    public TimeSpan Overlap { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How long a new key is published before it signs, so resource services have fetched it; and how long a new encryption
    /// key only decrypts before it encrypts, so every instance has loaded it (must exceed <see cref="CheckInterval"/>).
    /// </summary>
    public TimeSpan ActivationDelay { get; set; } = TimeSpan.FromDays(1);

    /// <summary>
    /// How old the encryption key (refresh tokens and codes) may get before a successor is created. Default: 90 days. Rotates
    /// while <see cref="RotationEnabled"/>, also while another provider signs (AUTHN-11).
    /// </summary>
    public TimeSpan EncryptionRotationInterval { get; set; } = TimeSpan.FromDays(90);

    /// <summary>How often the rotation service checks whether a key is due for creation, retirement or activation. Default: 1 hour.</summary>
    public TimeSpan CheckInterval { get; set; } = TimeSpan.FromHours(1);
}

/// <summary>
/// Token keys kept in the database, private keys protected with Data Protection. Signing keys rotate
/// (<see cref="KeyRotationService"/>), and so does the encryption key (for refresh tokens and codes; AUTHN-11). Loads lazily and
/// creates the first keys itself, so a fresh database works without setup: in a serializable transaction, so replicas
/// starting together agree on one key of each kind. A key this instance can't decrypt is skipped, never retired (another
/// instance, with the right key ring, may be using it); when none can be decrypted, loading fails. While another provider
/// signs (Key Vault, a certificate), the store keeps only the encryption key and creates no signing key (AUTHN-19); the
/// signing keys it had stay published for validation until they retire, <see cref="SigningKeyOptions.Overlap"/> after the
/// first start with the other provider, so the tokens they signed keep working.
/// </summary>
public sealed partial class DatabaseKeyStore(
    IServiceScopeFactory scopes,
    IServiceProvider services,
    IDataProtectionProvider dataProtection,
    IOptions<SigningKeyOptions> options,
    TimeProvider time,
    ILogger<DatabaseKeyStore> logger) : ITokenKeyProvider
{
    private const string Purpose = "JeffOps.Authentication.TokenKeys";

    private readonly IDataProtector _protector = dataProtection.CreateProtector(Purpose);
    private readonly Lock _gate = new();
    private Snapshot? _snapshot;
    private string? _announced;
    private bool? _signs;

    /// <inheritdoc />
    public event EventHandler? KeysChanged;

    /// <inheritdoc />
    public IReadOnlyList<SigningKey> GetSigningKeys() => Current().Signing;

    /// <summary>
    /// The database's signing keys that no longer sign (another provider signs, or they are due to retire), published so
    /// tokens they signed still validate until they retire.
    /// </summary>
    public IReadOnlyList<SigningKey> GetRetiringSigningKeys() => Current().Retiring;

    /// <summary>
    /// The keys of the tokens the server reads back itself (refresh tokens and codes): the one that encrypts now first, the
    /// others only decrypt. A new key encrypts once its activation time has passed, so every instance can read what it encrypts.
    /// </summary>
    public IReadOnlyList<RSA> GetEncryptionKeys()
    {
        var keys = Current().Encryption;
        var active = Active(keys, time.GetUtcNow());
        return active is null ? [] : [.. keys.Where(key => key != active).Prepend(active).Select(key => key.Key)];
    }

    /// <summary>
    /// The keys that sign the tokens only this server reads back (refresh tokens, authorization codes, device and user codes)
    /// while another provider (Key Vault) signs the tokens others validate: the one that signs now first, the others only
    /// validate. Each is derived (HKDF-SHA512) from an encryption key, so it rotates, activates and retires with it, and every
    /// instance that can read a refresh token can check its signature. Symmetric: never published, and never accepted for
    /// any other token type (<see cref="Server.ServerTokenSigning"/>).
    /// </summary>
    public IReadOnlyList<SymmetricSecurityKey> GetServerTokenSigningKeys()
    {
        var keys = Current().Encryption;
        var active = Active(keys, time.GetUtcNow());
        return active is null ? [] : [.. keys.Where(key => key != active).Prepend(active).Select(key => key.ServerSigning)];
    }

    /// <summary>
    /// Whether the database signs tokens: no other signing key provider is registered. Asked once, when the keys are first
    /// loaded (the provider is a singleton by then).
    /// </summary>
    internal bool Signs => _signs ??= services.GetService<ITokenKeyProvider>() is null or DatabaseKeyStore;

    /// <summary>
    /// Re-reads the keys and notifies listeners. Called after rotation creates or retires a key. Readers keep the previous keys
    /// until the new ones are loaded: there is never a moment without keys.
    /// </summary>
    public void Reload()
    {
        Load(force: true);
        KeysChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Whether the keys loaded are exactly the active keys in storage (another instance may have rotated).</summary>
    public bool IsCurrent(IEnumerable<string> activeKeyIds) =>
        Volatile.Read(ref _snapshot) is { } snapshot && snapshot.KeyIds.SetEquals(activeKeyIds);

    /// <summary>
    /// Notifies listeners when the key that should sign or encrypt now differs from the one last announced: a pending key's
    /// activation time has passed. Nothing in storage changes then, so only the clock can tell.
    /// </summary>
    public void NotifyIfSignerChanged()
    {
        var current = Announcement(Current(), time.GetUtcNow());
        if (current == Volatile.Read(ref _announced))
        {
            return;
        }

        Volatile.Write(ref _announced, current);
        KeysChanged?.Invoke(this, EventArgs.Empty);
    }

    private static string Announcement(Snapshot snapshot, DateTimeOffset now) =>
        $"{(snapshot.Signing.FirstOrDefault(key => key.ActivatesAt <= now) ?? snapshot.Signing.LastOrDefault())?.KeyId}|{Active(snapshot.Encryption, now)?.KeyId}";

    private static EncryptionKey? Active(IReadOnlyList<EncryptionKey> newestFirst, DateTimeOffset now) =>
        newestFirst.FirstOrDefault(key => key.ActivatesAt <= now) ?? newestFirst.LastOrDefault();

    internal StoredKey CreateKey(KeyUse use, DateTimeOffset now, TimeSpan activationDelay)
    {
        using var rsa = RSA.Create(options.Value.RsaKeySize);
        return StoredKey.Create(use, _protector.Protect(Convert.ToBase64String(rsa.ExportPkcs8PrivateKey())), now, activationDelay);
    }

    private Snapshot Current() => Volatile.Read(ref _snapshot) ?? Load(force: false);

    private Snapshot Load(bool force)
    {
        lock (_gate)
        {
            if (!force && _snapshot is { } loaded)
            {
                return loaded;
            }

            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            var now = time.GetUtcNow();
            var signs = Signs;
            var (stored, signing, retiring, encryption) = KeyTransaction.Run(db, () =>
            {
                // Retired keys are few (one a month at most): read them all and keep the live ones, those not retired or
                // due to retire later. A key due to retire never signs again, also when the database signs again: a fresh
                // signer is created and the old key only validates until it retires.
                var keys = db.StoredKeys.ToList();
                var stored = keys.Where(key => key.IsLive(now)).ToList();
                var signing = signs ? LoadOrCreate(db, [.. stored.Where(key => key.RetiredAt is null)], KeyUse.Signing, now) : [];
                var retiring = Readable([.. stored.Where(key => !signs || key.RetiredAt is not null)], KeyUse.Signing, out _);
                var encryption = LoadOrCreate(db, stored, KeyUse.Encryption, now);
                db.SaveChanges();
                return (stored, signing, retiring, encryption);
            });

            var snapshot = new Snapshot(
                [.. signing.OrderByDescending(pair => pair.Stored.CreatedAt).Select(pair => new SigningKey(pair.Stored.KeyId, pair.Key, pair.Stored.ActivatesAt))],
                [.. retiring.OrderByDescending(pair => pair.Stored.CreatedAt).Select(pair => new SigningKey(pair.Stored.KeyId, pair.Key, pair.Stored.ActivatesAt))],
                [.. encryption.OrderByDescending(pair => pair.Stored.CreatedAt).Select(pair => new EncryptionKey(pair.Stored.KeyId, pair.Key, pair.Stored.ActivatesAt, ServerSigningKey(pair.Stored.KeyId, pair.Key)))],
                stored.Select(key => key.KeyId).Concat(signing.Concat(encryption).Select(pair => pair.Stored.KeyId)).ToHashSet(StringComparer.Ordinal));
            Volatile.Write(ref _announced, Announcement(snapshot, now));

            // Published whole and at once: a reader sees the old keys or the new ones, never none.
            Volatile.Write(ref _snapshot, snapshot);
            return snapshot;
        }
    }

    private sealed record Snapshot(IReadOnlyList<SigningKey> Signing, IReadOnlyList<SigningKey> Retiring, IReadOnlyList<EncryptionKey> Encryption, HashSet<string> KeyIds);

    private sealed record EncryptionKey(string KeyId, RSA Key, DateTimeOffset ActivatesAt, SymmetricSecurityKey ServerSigning);

    /// <summary>The label that separates the derived signing key from the encryption key it comes from.</summary>
    private static readonly byte[] ServerSigningInfo = "JeffOps.Authentication.ServerTokenSigning.v1"u8.ToArray();

    /// <summary>
    /// The server-token signing key derived from encryption key <paramref name="keyId"/>: HKDF-SHA512 over its private key's
    /// canonical components (D, P and Q, each left-padded to a fixed length from the modulus), 512 bits, for HMAC-SHA512. Not over
    /// an encoding such as PKCS#8, which may differ between platforms and imports of the same key. Never leaves the process; its
    /// key id names the encryption key it comes from.
    /// </summary>
    internal static SymmetricSecurityKey ServerSigningKey(string keyId, RSA key)
    {
        var parameters = key.ExportParameters(includePrivateParameters: true);
        var modulus = parameters.Modulus!.Length;
        var half = (modulus + 1) / 2;
        var material = new byte[modulus + (2 * half)];
        try
        {
            Place(parameters.D!, material.AsSpan(0, modulus));
            Place(parameters.P!, material.AsSpan(modulus, half));
            Place(parameters.Q!, material.AsSpan(modulus + half, half));
            return new SymmetricSecurityKey(HKDF.DeriveKey(HashAlgorithmName.SHA512, material, 64, salt: [], info: ServerSigningInfo)) { KeyId = $"{keyId}.server" };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
            CryptographicOperations.ZeroMemory(parameters.D);
            CryptographicOperations.ZeroMemory(parameters.P);
            CryptographicOperations.ZeroMemory(parameters.Q);
            CryptographicOperations.ZeroMemory(parameters.DP);
            CryptographicOperations.ZeroMemory(parameters.DQ);
            CryptographicOperations.ZeroMemory(parameters.InverseQ);
        }

        // Big-endian, right-aligned in its fixed-length slot (leading zero bytes stripped by one export are restored here).
        static void Place(byte[] value, Span<byte> slot)
        {
            var significant = value.AsSpan().TrimStart((byte)0);
            if (significant.Length > slot.Length)
            {
                throw new CryptographicException("An RSA private key component is longer than its modulus allows.");
            }

            significant.CopyTo(slot[(slot.Length - significant.Length)..]);
        }
    }

    private List<(StoredKey Stored, RSA Key)> Readable(List<StoredKey> stored, KeyUse use, out int unreadable)
    {
        var keys = new List<(StoredKey, RSA)>();
        unreadable = 0;
        foreach (var record in stored.Where(key => key.Use == use))
        {
            try
            {
                var rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(_protector.Unprotect(record.ProtectedPrivateKey)), out _);
                keys.Add((record, rsa));
            }
            catch (Exception exception) when (exception is CryptographicException or FormatException)
            {
                // Not retired: the key ring may only be missing here (a misconfigured instance), not everywhere.
                LogUnreadableKey(logger, exception, record.KeyId);
                unreadable++;
            }
        }

        return keys;
    }

    private List<(StoredKey Stored, RSA Key)> LoadOrCreate(AuthenticationDbContext db, List<StoredKey> stored, KeyUse use, DateTimeOffset now)
    {
        var keys = Readable(stored, use, out var unreadable);
        if (keys.Count == 0 && unreadable > 0)
        {
            throw new InvalidOperationException(
                $"None of the stored {use} keys can be decrypted with this instance's Data Protection key ring. Give it the key ring " +
                "the other instances use. If that key ring is lost for good, retire the keys (set RetiredAt) to start new ones.");
        }

        if (keys.Count == 0)
        {
            // The first key of a store signs immediately: nothing has been published before it.
            var record = CreateKey(use, now, TimeSpan.Zero);
            db.StoredKeys.Add(record);
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(_protector.Unprotect(record.ProtectedPrivateKey)), out _);
            keys.Add((record, rsa));
        }

        return keys;
    }

    [LoggerMessage(EventId = 8201, Level = LogLevel.Error, Message = "Token key {KeyId} can't be decrypted with this instance's Data Protection key ring; skipping it.")]
    private static partial void LogUnreadableKey(ILogger logger, Exception exception, string keyId);
}

/// <summary>
/// Runs a read-then-write of the key table in a serializable transaction, so two instances can't both see "no key" and
/// both create one: the second waits or fails, and runs again on what the first wrote. On SQL Server the transaction first
/// takes an exclusive application lock: two serializable read-then-insert transactions would otherwise both hold the range
/// lock and deadlock on the insert, and EF logs the victim's failed command at Error before the retry. With the lock the
/// second instance waits and then reads the first one's keys.
/// </summary>
internal static class KeyTransaction
{
    private const int MaxTries = 5;
    private const string SqlServer = "Microsoft.EntityFrameworkCore.SqlServer";

    // Owned by the transaction, so commit or rollback releases it. The wait stays under the default 30 s command timeout.
    private const string TakeLock =
        "DECLARE @result int; " +
        "EXEC @result = sp_getapplock @Resource = N'JeffOps.Authentication.TokenKeys', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 25000; " +
        "IF @result < 0 THROW 51000, N'Timed out waiting for the token key lock.', 1;";

    public static T Run<T>(AuthenticationDbContext db, Func<T> work)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                // The provider's execution strategy (SQL Server retries deadlocks) owns the transaction.
                return db.Database.CreateExecutionStrategy().Execute(() =>
                {
                    db.ChangeTracker.Clear();
                    using var transaction = db.Database.BeginTransaction(System.Data.IsolationLevel.Serializable);
                    if (db.Database.ProviderName == SqlServer)
                    {
                        db.Database.ExecuteSqlRaw(TakeLock);
                    }

                    var result = work();
                    transaction.Commit();
                    return result;
                });
            }
            catch (Exception exception) when (attempt < MaxTries && exception is DbUpdateException or System.Data.Common.DbException)
            {
                // Another instance got there first (SQLite: the database was locked): read again.
                db.ChangeTracker.Clear();
            }
        }
    }

    public static async Task<T> RunAsync<T>(AuthenticationDbContext db, Func<Task<T>> work, CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await db.Database.CreateExecutionStrategy().ExecuteAsync(async ct =>
                {
                    db.ChangeTracker.Clear();
                    await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct).ConfigureAwait(false);
                    if (db.Database.ProviderName == SqlServer)
                    {
                        await db.Database.ExecuteSqlRawAsync(TakeLock, ct).ConfigureAwait(false);
                    }

                    var result = await work().ConfigureAwait(false);
                    await transaction.CommitAsync(ct).ConfigureAwait(false);
                    return result;
                }, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (attempt < MaxTries && exception is DbUpdateException or System.Data.Common.DbException)
            {
                db.ChangeTracker.Clear();
            }
        }
    }
}

/// <summary>
/// Rotates database signing keys and the encryption key on schedule and reloads the server's credentials when the set
/// changes or a pending key activates, without a restart (docs/DESIGN.md §17, I4). While another provider signs, only the
/// encryption key rotates (AUTHN-11).
/// </summary>
internal sealed partial class KeyRotationService(
    DatabaseKeyStore store,
    IServiceScopeFactory scopes,
    IOptions<SigningKeyOptions> options,
    TimeProvider time,
    ILogger<KeyRotationService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var settings = options.Value;
        if (!store.Signs)
        {
            // Another provider signs: the database's own signing keys are never published. The encryption key still rotates.
            try
            {
                await RetireUnusedSigningKeysAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }
#pragma warning disable CA1031 // Leftover keys are harmless; logged and tried again at the next start.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogRotationFailed(logger, exception);
            }
        }

        if (!settings.RotationEnabled)
        {
            return;
        }

        using var timer = new PeriodicTimer(settings.CheckInterval, time);
        do
        {
            try
            {
                await RotateOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // A failed pass is logged and retried at the next tick.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogRotationFailed(logger, exception);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    /// <summary>
    /// While another provider signs, the stored signing keys no longer sign: they retire <see cref="SigningKeyOptions.Overlap"/>
    /// after the first start that found them unused (a later start keeps that time), and are published until then so the
    /// tokens they signed still validate.
    /// </summary>
    internal async Task RetireUnusedSigningKeysAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        var retiresAt = now + options.Value.Overlap;
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
        var retired = await KeyTransaction.RunAsync(db, async () =>
        {
            var unused = await db.StoredKeys.Where(key => key.RetiredAt == null && key.Use == KeyUse.Signing).ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var key in unused)
            {
                key.Retire(retiresAt);
            }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return unused.Count;
        }, cancellationToken).ConfigureAwait(false);
        if (retired > 0)
        {
            LogUnusedKeysRetired(logger, retired, retiresAt);
        }
    }

    internal async Task RotateOnceAsync(CancellationToken cancellationToken)
    {
        var signs = store.Signs;
        var settings = options.Value;
        var now = time.GetUtcNow();

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();

        // In one serializable transaction: of replicas checking together, one rotates and the others see its result.
        var (changed, activeIds) = await KeyTransaction.RunAsync(db, async () =>
        {
            var keys = await db.StoredKeys.ToListAsync(cancellationToken).ConfigureAwait(false);
            var all = keys.Where(key => key.RetiredAt == null).ToList();
            var plan = signs
                ? KeyRotation.Plan([.. all.Where(key => key.Use == KeyUse.Signing)], now, settings.RotationInterval, settings.Overlap)
                : new KeyRotationPlan(false, []);
            if (plan.CreateNew)
            {
                var created = store.CreateKey(KeyUse.Signing, now, settings.ActivationDelay);
                db.StoredKeys.Add(created);
                all.Add(created);
                LogKeyCreated(logger, created.KeyId, created.ActivatesAt);
            }

            foreach (var retired in plan.ToRetire)
            {
                retired.Retire(now);
                all.Remove(retired);
                LogKeyRetired(logger, retired.KeyId);
            }

            // The encryption key: a successor only decrypts until every instance has loaded it, then encrypts; the old one
            // decrypts for the overlap, longer than any refresh token it encrypted lives.
            var encryption = KeyRotation.Plan([.. all.Where(key => key.Use == KeyUse.Encryption)], now, settings.EncryptionRotationInterval, settings.Overlap);
            if (encryption.CreateNew)
            {
                var created = store.CreateKey(KeyUse.Encryption, now, settings.ActivationDelay);
                db.StoredKeys.Add(created);
                all.Add(created);
                LogEncryptionKeyCreated(logger, created.KeyId, created.ActivatesAt);
            }

            foreach (var retired in encryption.ToRetire)
            {
                retired.Retire(now);
                all.Remove(retired);
                LogEncryptionKeyRetired(logger, retired.KeyId);
            }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            var changed = plan.CreateNew || plan.ToRetire.Count > 0 || encryption.CreateNew || encryption.ToRetire.Count > 0;

            // The live keys, as the store loads them: keys due to retire later count until then.
            return (changed, all.Select(key => key.KeyId).Concat(keys.Where(key => key.RetiredAt != null && key.IsLive(now)).Select(key => key.KeyId)).ToList());
        }, cancellationToken).ConfigureAwait(false);

        // Another replica may have rotated: reload whenever storage holds other keys than the ones loaded here.
        if (changed || !store.IsCurrent(activeIds))
        {
            store.Reload();
        }
        else
        {
            store.NotifyIfSignerChanged();
        }
    }

    [LoggerMessage(EventId = 8202, Level = LogLevel.Information, Message = "Created signing key {KeyId}; it is published now and signs from {ActivatesAt:o}.")]
    private static partial void LogKeyCreated(ILogger logger, string keyId, DateTimeOffset activatesAt);

    [LoggerMessage(EventId = 8203, Level = LogLevel.Information, Message = "Retired signing key {KeyId}; every token it signed has expired.")]
    private static partial void LogKeyRetired(ILogger logger, string keyId);

    [LoggerMessage(EventId = 8206, Level = LogLevel.Information, Message = "Created encryption key {KeyId}; it decrypts now and encrypts from {ActivatesAt:o}.")]
    private static partial void LogEncryptionKeyCreated(ILogger logger, string keyId, DateTimeOffset activatesAt);

    [LoggerMessage(EventId = 8207, Level = LogLevel.Information, Message = "Retired encryption key {KeyId}; every token it encrypted has expired.")]
    private static partial void LogEncryptionKeyRetired(ILogger logger, string keyId);

    [LoggerMessage(EventId = 8204, Level = LogLevel.Error, Message = "Signing-key rotation failed; retrying at the next check.")]
    private static partial void LogRotationFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 8205, Level = LogLevel.Information, Message = "Another provider signs: {Count} database signing keys stay published for validation and retire at {RetiresAt:o}.")]
    private static partial void LogUnusedKeysRetired(ILogger logger, int count, DateTimeOffset retiresAt);
}
