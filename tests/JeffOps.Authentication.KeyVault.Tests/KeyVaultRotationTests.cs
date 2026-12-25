using System.Security.Claims;
using System.Security.Cryptography;
using JeffOps.Authentication.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace JeffOps.Authentication.KeyVault.Tests;

/// <summary>Key Vault key rotation: publish first, sign later (AUTHN-9).</summary>
public sealed class KeyVaultRotationTests
{
    [Fact]
    public async Task A_new_version_is_published_at_once_and_signs_only_after_the_delay_so_replicas_validate_each_other()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow().AddDays(-30));
        var a = Provider(vault, clock);
        var b = Provider(vault, clock);
        Signer(a).ShouldBe("v1");
        Signer(b).ShouldBe("v1");

        // Rotated in the vault; replica A looked, replica B not yet.
        vault.Add("v2", clock.GetUtcNow());
        var changes = 0;
        a.KeysChanged += (_, _) => changes++;
        await a.RefreshAsync(TestContext.Current.CancellationToken);
        a.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v2", "v1"]);
        Signer(a).ShouldBe("v1", "a new version is only published until the delay has passed");
        changes.ShouldBe(1);
        (await ValidatesAt(b, Sign(a))).ShouldBeTrue("B still publishes the version A signs with");

        // B looks within the delay; after it, A signs with the new version, which B publishes.
        await b.RefreshAsync(TestContext.Current.CancellationToken);
        clock.Advance(Options().ActivationDelay);
        await a.RefreshAsync(TestContext.Current.CancellationToken);
        Signer(a).ShouldBe("v2");
        changes.ShouldBe(2, "the clock alone changed the signer: listeners reload");
        (await ValidatesAt(b, Sign(a))).ShouldBeTrue();
    }

    [Fact]
    public void A_provider_started_after_a_rotation_publishes_both_versions()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow().AddDays(-30));
        vault.Add("v2", clock.GetUtcNow().AddMinutes(-10));
        vault.Add("v0", clock.GetUtcNow().AddDays(-60));

        var restarted = Provider(vault, clock);

        restarted.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v2", "v1"], "the two newest versions");
        Signer(restarted).ShouldBe("v1", "the same signer as the replicas that saw the rotation happen");
    }

    [Fact]
    public async Task A_disabled_version_is_neither_published_nor_signs()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow().AddDays(-30));
        vault.Add("v2", clock.GetUtcNow().AddMinutes(-10));
        var provider = Provider(vault, clock);
        Signer(provider).ShouldBe("v1");

        // Key compromise: v1 is disabled in the vault; v2 signs at the next check although its delay hasn't passed.
        vault.Disable("v1");
        await provider.RefreshAsync(TestContext.Current.CancellationToken);

        provider.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v2"]);
        Signer(provider).ShouldBe("v2");
    }

    [Fact]
    public async Task Versions_that_signed_within_the_overlap_stay_published_however_quickly_the_key_rotates()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow().AddDays(-30));
        vault.Add("v2", clock.GetUtcNow().AddHours(-2));
        vault.Add("v3", clock.GetUtcNow());

        var provider = Provider(vault, clock);

        provider.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v3", "v2", "v1"], "v1 signed until an hour ago: its refresh tokens still live");
        Signer(provider).ShouldBe("v2");

        clock.Advance(Options().Overlap);
        await provider.RefreshAsync(TestContext.Current.CancellationToken);
        provider.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v3", "v2"], "v2 stopped signing less than the overlap ago");
    }

    [Fact]
    public async Task The_versions_are_read_once_at_start_and_reading_the_keys_afterwards_never_reaches_the_vault()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow().AddDays(-30));
        ITokenKeyProvider provider = Provider(vault, clock);

        await provider.LoadAsync(TestContext.Current.CancellationToken);
        var calls = vault.Calls;
        calls.ShouldBe(2, "one list and one open, awaited");
        await provider.LoadAsync(TestContext.Current.CancellationToken);
        for (var i = 0; i < 10; i++)
        {
            provider.GetSigningKeys().ShouldHaveSingleItem().KeyId.ShouldBe("v1");
        }

        vault.Calls.ShouldBe(calls, "requests read the loaded keys");
    }

    [Fact]
    public void A_signer_before_its_activation_time_is_warned_about()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow());
        var logs = new Logs();

        var provider = Provider(vault, clock, logs);
        Signer(provider).ShouldBe("v1");

        logs.Warnings.ShouldContain(message => message.Contains("v1", StringComparison.Ordinal) && message.Contains("before its activation time", StringComparison.Ordinal));
    }

    private sealed class Logs : Microsoft.Extensions.Logging.ILogger<KeyVaultKeyProvider>
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Warnings { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == Microsoft.Extensions.Logging.LogLevel.Warning)
            {
                Warnings.Enqueue(formatter(state, exception));
            }
        }
    }

    private static KeyVaultSigningOptions Options() => new() { VaultUri = new Uri("https://vault.test"), KeyName = "token-signing" };

    private static KeyVaultKeyProvider Provider(FakeVault vault, TimeProvider clock, Microsoft.Extensions.Logging.ILogger<KeyVaultKeyProvider>? logger = null)
    {
        var services = new ServiceCollection().AddSingleton<IKeyVersions>(vault).BuildServiceProvider();
        var provider = new KeyVaultKeyProvider(Microsoft.Extensions.Options.Options.Create(Options()), services, clock, logger ?? NullLogger<KeyVaultKeyProvider>.Instance);
        lock (Clocks)
        {
            Clocks[provider] = clock;
        }

        return provider;
    }

    private static string? Signer(KeyVaultKeyProvider provider) => KeyVaultKeyProvider.Signer(provider.GetSigningKeys(), ClockOf(provider).GetUtcNow());

    private static TimeProvider ClockOf(KeyVaultKeyProvider provider)
    {
        lock (Clocks)
        {
            return Clocks[provider];
        }
    }

    private static readonly Dictionary<KeyVaultKeyProvider, TimeProvider> Clocks = [];

    private static string Sign(KeyVaultKeyProvider provider)
    {
        var keys = provider.GetSigningKeys();
        var signer = keys.Single(key => key.KeyId == Signer(provider));
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://issuer.test",
            Subject = new ClaimsIdentity([new Claim("sub", "someone")]),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(signer.Key) { KeyId = signer.KeyId }, SecurityAlgorithms.RsaSha256),
        });
    }

    private static async Task<bool> ValidatesAt(KeyVaultKeyProvider provider, string token)
    {
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "https://issuer.test",
            ValidateAudience = false,
            ValidateLifetime = false,
            IssuerSigningKeys = provider.GetSigningKeys().Select(key => new RsaSecurityKey(key.Key) { KeyId = key.KeyId }),
        });
        return result.IsValid;
    }

    private sealed class ManualClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    /// <summary>A key in a vault: versions with their creation time, each with a local RSA key standing in for the vault's.</summary>
    private sealed class FakeVault : IKeyVersions, IDisposable
    {
        private readonly List<KeyVersion> _versions = [];
        private readonly Dictionary<string, RSA> _keys = new(StringComparer.Ordinal);

        public void Add(string version, DateTimeOffset created)
        {
            _versions.Add(new KeyVersion(version, created, Enabled: true));
            _keys[version] = RSA.Create(2048);
        }

        public void Disable(string version)
        {
            var index = _versions.FindIndex(item => item.Version == version);
            _versions[index] = _versions[index] with { Enabled = false };
        }

        public int Calls { get; private set; }

        public Task<IReadOnlyList<KeyVersion>> ListAsync(CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult<IReadOnlyList<KeyVersion>>([.. _versions]);
        }

        public Task<SigningKey> OpenAsync(string version, DateTimeOffset activatesAt, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new SigningKey(version, _keys[version], activatesAt));
        }

        public void Dispose()
        {
            foreach (var key in _keys.Values)
            {
                key.Dispose();
            }
        }
    }
}
