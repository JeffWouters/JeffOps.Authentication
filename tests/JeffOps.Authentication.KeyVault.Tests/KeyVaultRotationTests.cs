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
        a.Refresh();
        a.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v2", "v1"]);
        Signer(a).ShouldBe("v1", "a new version is only published until the delay has passed");
        changes.ShouldBe(1);
        (await ValidatesAt(b, Sign(a))).ShouldBeTrue("B still publishes the version A signs with");

        // B looks within the delay; after it, A signs with the new version, which B publishes.
        b.Refresh();
        clock.Advance(Options().ActivationDelay);
        a.Refresh();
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
    public void A_disabled_version_is_neither_published_nor_signs()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var vault = new FakeVault();
        vault.Add("v1", clock.GetUtcNow().AddDays(-30));
        vault.Add("v2", clock.GetUtcNow().AddMinutes(-10));
        var provider = Provider(vault, clock);
        Signer(provider).ShouldBe("v1");

        // Key compromise: v1 is disabled in the vault; v2 signs at the next check although its delay hasn't passed.
        vault.Disable("v1");
        provider.Refresh();

        provider.GetSigningKeys().Select(key => key.KeyId).ShouldBe(["v2"]);
        Signer(provider).ShouldBe("v2");
    }

    private static KeyVaultSigningOptions Options() => new() { VaultUri = new Uri("https://vault.test"), KeyName = "token-signing" };

    private static KeyVaultKeyProvider Provider(FakeVault vault, TimeProvider clock)
    {
        var services = new ServiceCollection().AddSingleton<IKeyVersions>(vault).BuildServiceProvider();
        var provider = new KeyVaultKeyProvider(Microsoft.Extensions.Options.Options.Create(Options()), services, clock, NullLogger<KeyVaultKeyProvider>.Instance);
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

        public IReadOnlyList<KeyVersion> List() => [.. _versions];

        public SigningKey Open(string version, DateTimeOffset activatesAt) => new(version, _keys[version], activatesAt);

        public void Dispose()
        {
            foreach (var key in _keys.Values)
            {
                key.Dispose();
            }
        }
    }
}
