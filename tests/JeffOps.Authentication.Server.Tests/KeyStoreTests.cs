using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Domain.Keys;
using JeffOps.Authentication.Infrastructure.Keys;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>Token keys shared by several instances of the token server (security review M12).</summary>
public sealed class KeyStoreTests
{
    [Fact]
    public async Task Another_instance_s_rotation_is_picked_up_at_the_next_check()
    {
        await using var server = await TokenServerHost.StartAsync();
        server.Services.GetRequiredService<DatabaseKeyStore>().GetSigningKeys().ShouldNotBeEmpty();
        var other = ActivatorUtilities.CreateInstance<DatabaseKeyStore>(server.Services);
        var otherRotation = ActivatorUtilities.CreateInstance<KeyRotationService>(server.Services, other);
        other.GetSigningKeys().Count.ShouldBe(1);

        server.Time.Advance(TimeSpan.FromDays(31));
        await server.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<KeyRotationService>().Single()
            .RotateOnceAsync(TestContext.Current.CancellationToken);
        other.GetSigningKeys().Count.ShouldBe(1, "the other instance hasn't looked yet");

        // Its own check finds nothing to rotate, but storage holds keys it hasn't loaded: it loads them.
        await otherRotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        other.GetSigningKeys().Count.ShouldBe(2);
        (await ActiveKeysAsync(server)).Count(key => key.Use == KeyUse.Signing).ShouldBe(2, "one new key, not one per instance");
    }

    [Fact]
    public async Task An_instance_with_another_key_ring_retires_nothing_and_refuses_to_start_new_keys()
    {
        await using var server = await TokenServerHost.StartAsync();
        server.Services.GetRequiredService<DatabaseKeyStore>().GetSigningKeys().ShouldNotBeEmpty();
        var before = await ActiveKeysAsync(server);

        var misconfigured = ActivatorUtilities.CreateInstance<DatabaseKeyStore>(server.Services, new EphemeralDataProtectionProvider());
        Should.Throw<InvalidOperationException>(() => misconfigured.GetSigningKeys());

        (await ActiveKeysAsync(server)).Select(key => key.KeyId).ShouldBe(before.Select(key => key.KeyId), ignoreOrder: true);
    }

    [Fact]
    public async Task Instances_starting_on_an_empty_store_agree_on_one_key_of_each_kind()
    {
        await using var server = await TokenServerHost.StartAsync();
        await using (var scope = server.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().StoredKeys.ExecuteDeleteAsync(TestContext.Current.CancellationToken);
        }

        var instances = Enumerable.Range(0, 6).Select(_ => ActivatorUtilities.CreateInstance<DatabaseKeyStore>(server.Services)).ToList();
        await Task.WhenAll(instances.Select(instance => Task.Run(() => instance.GetEncryptionKeys(), TestContext.Current.CancellationToken)));

        var stored = await ActiveKeysAsync(server);
        stored.Count(key => key.Use == KeyUse.Signing).ShouldBe(1);
        stored.Count(key => key.Use == KeyUse.Encryption).ShouldBe(1);
        instances.Select(instance => instance.GetSigningKeys().Single().KeyId).Distinct().ShouldHaveSingleItem();
    }

    [Fact]
    public async Task Instances_starting_and_rotating_together_agree_without_an_error()
    {
        // The SQL Server lane is where two serializable read-then-insert transactions deadlock; the loser must wait for the
        // winner's keys, not be chosen as a deadlock victim and logged at Error by EF.
        var logs = new MalformedRequestTests.LevelledLogs();
        await using var server = await TokenServerHost.StartAsync(configure: builder =>
        {
            builder.Logging.SetMinimumLevel(LogLevel.Debug);
            builder.Services.AddSingleton<ILoggerProvider>(logs);
        });
        await using (var scope = server.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().StoredKeys.ExecuteDeleteAsync(TestContext.Current.CancellationToken);
        }

        var instances = Enumerable.Range(0, 8).Select(_ => ActivatorUtilities.CreateInstance<DatabaseKeyStore>(server.Services)).ToList();
        var rotations = instances.Select(instance => ActivatorUtilities.CreateInstance<KeyRotationService>(server.Services, instance)).ToList();
        using var start = new ManualResetEventSlim();
        await Task.WhenAll(
            instances.Select(instance => Task.Run(() => { start.Wait(TestContext.Current.CancellationToken); instance.GetEncryptionKeys(); }, TestContext.Current.CancellationToken))
                .Concat(rotations.Select(rotation => Task.Run(async () => { start.Wait(TestContext.Current.CancellationToken); await rotation.RotateOnceAsync(TestContext.Current.CancellationToken); }, TestContext.Current.CancellationToken)))
                .Append(Task.Run(start.Set, TestContext.Current.CancellationToken)));

        var stored = await ActiveKeysAsync(server);
        stored.Count(key => key.Use == KeyUse.Signing).ShouldBe(1);
        stored.Count(key => key.Use == KeyUse.Encryption).ShouldBe(1);
        instances.Select(instance => instance.GetSigningKeys().Single().KeyId).Distinct().ShouldHaveSingleItem();
        logs.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task While_another_provider_signs_the_database_creates_no_signing_keys_and_retires_its_old_ones_after_the_overlap()
    {
        var logs = new MalformedRequestTests.LevelledLogs();
        await using var server = await TokenServerHost.StartAsync(configure: builder =>
        {
            builder.Services.AddSingleton<ILoggerProvider>(logs);
            builder.Services.AddSingleton<ITokenKeyProvider, FixedKeys>();
        });
        var store = server.Services.GetRequiredService<DatabaseKeyStore>();
        var settings = server.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<SigningKeyOptions>>().Value;
        var credentials = server.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<OpenIddict.Server.OpenIddictServerOptions>>();
        store.GetEncryptionKeys().ShouldNotBeEmpty();
        store.GetSigningKeys().ShouldBeEmpty();

        // A signing key left from before the other provider took over: still published, for the tokens it signed.
        StoredKey left;
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            left = store.CreateKey(KeyUse.Signing, server.Time.GetUtcNow(), TimeSpan.Zero);
            db.StoredKeys.Add(left);
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        var rotation = server.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<KeyRotationService>().Single();
        await rotation.RetireUnusedSigningKeysAsync(TestContext.Current.CancellationToken);
        await rotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        store.GetRetiringSigningKeys().Select(key => key.KeyId).ShouldBe([left.KeyId]);
        credentials.CurrentValue.SigningCredentials.Select(credential => credential.Key.KeyId).ShouldBe(["fixed", left.KeyId], "the other provider signs; the old key only validates");
        ((Microsoft.IdentityModel.Tokens.AsymmetricSecurityKey)credentials.CurrentValue.SigningCredentials[1].Key).PrivateKeyStatus
            .ShouldBe(Microsoft.IdentityModel.Tokens.PrivateKeyStatus.DoesNotExist, "only its public half is handed to OpenIddict");

        // A later start keeps the first start's time.
        server.Time.Advance(settings.Overlap - TimeSpan.FromHours(1));
        await rotation.RetireUnusedSigningKeysAsync(TestContext.Current.CancellationToken);
        await rotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        store.GetRetiringSigningKeys().ShouldHaveSingleItem();

        server.Time.Advance(TimeSpan.FromHours(2));
        await rotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        store.GetRetiringSigningKeys().ShouldBeEmpty();
        credentials.CurrentValue.SigningCredentials.Select(credential => credential.Key.KeyId).ShouldBe(["fixed"]);

        var active = await ActiveKeysAsync(server);
        active.ShouldNotContain(key => key.Use == KeyUse.Signing);
        active.Count(key => key.Use == KeyUse.Encryption).ShouldBe(1);
        logs.Messages.ShouldNotContain(message => message.StartsWith("Created signing key", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_encryption_key_rotates_while_another_provider_signs_and_a_successor_encrypts_only_once_every_instance_has_it()
    {
        await using var server = await TokenServerHost.StartAsync(configure: builder => builder.Services.AddSingleton<ITokenKeyProvider, FixedKeys>());
        var store = server.Services.GetRequiredService<DatabaseKeyStore>();
        var settings = server.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<SigningKeyOptions>>().Value;
        var credentials = server.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<OpenIddict.Server.OpenIddictServerOptions>>();
        var rotation = server.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<KeyRotationService>().Single();
        var first = Modulus(store.GetEncryptionKeys().ShouldHaveSingleItem());
        Encryptor(credentials).ShouldBe(first);

        server.Time.Advance(settings.EncryptionRotationInterval + TimeSpan.FromMinutes(1));
        await rotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        store.GetEncryptionKeys().Count.ShouldBe(2);
        Modulus(store.GetEncryptionKeys()[0]).ShouldBe(first, "a new key only decrypts until every instance has loaded it");
        Encryptor(credentials).ShouldBe(first);
        credentials.CurrentValue.EncryptionCredentials.Count.ShouldBe(2, "the server can already read what the new key encrypts");

        server.Time.Advance(settings.ActivationDelay);
        await rotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        var second = Modulus(store.GetEncryptionKeys()[0]);
        second.ShouldNotBe(first);
        Encryptor(credentials).ShouldBe(second, "the server's credentials follow, though the database doesn't sign");

        server.Time.Advance(settings.Overlap);
        await rotation.RotateOnceAsync(TestContext.Current.CancellationToken);
        Modulus(store.GetEncryptionKeys().ShouldHaveSingleItem()).ShouldBe(second);
        (await ActiveKeysAsync(server)).Count(key => key.Use == KeyUse.Encryption).ShouldBe(1);
        (await ActiveKeysAsync(server)).ShouldNotContain(key => key.Use == KeyUse.Signing);
    }

    private static string Modulus(System.Security.Cryptography.RSA key) => Convert.ToBase64String(key.ExportParameters(false).Modulus!);

    private static string Encryptor(Microsoft.Extensions.Options.IOptionsMonitor<OpenIddict.Server.OpenIddictServerOptions> credentials) =>
        Modulus(((Microsoft.IdentityModel.Tokens.RsaSecurityKey)credentials.CurrentValue.EncryptionCredentials[0].Key).Rsa);

    [Fact]
    public async Task A_key_due_to_retire_never_signs_again_and_one_retired_in_the_past_is_gone()
    {
        await using var server = await TokenServerHost.StartAsync();
        var store = server.Services.GetRequiredService<DatabaseKeyStore>();
        var old = store.GetSigningKeys().ShouldHaveSingleItem().KeyId;

        // Due to retire later (as after another provider signed): the database signs again with a fresh key.
        await RetireAsync(server, old, server.Time.GetUtcNow().AddDays(1));
        store.Reload();
        store.GetSigningKeys().ShouldHaveSingleItem().KeyId.ShouldNotBe(old);
        store.GetRetiringSigningKeys().Select(key => key.KeyId).ShouldBe([old], "it still validates what it signed");

        // The compromise kill: retired in the past, it is neither used nor published.
        await RetireAsync(server, old, server.Time.GetUtcNow().AddMinutes(-1));
        store.Reload();
        store.GetRetiringSigningKeys().ShouldBeEmpty();
        store.GetSigningKeys().ShouldNotContain(key => key.KeyId == old);
    }

    private static async Task RetireAsync(TokenServerHost server, string keyId, DateTimeOffset at)
    {
        await using var scope = server.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
        var id = Guid.ParseExact(keyId, "N");
        await db.StoredKeys.Where(key => key.Id == id).ExecuteUpdateAsync(setters => setters.SetProperty(key => key.RetiredAt, at), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task More_than_sixteen_signing_keys_fail_startup() =>
        (await Should.ThrowAsync<InvalidOperationException>(() => TokenServerHost.StartAsync(configure: builder =>
            builder.Services.AddSingleton<ITokenKeyProvider>(new FixedKeys(17))))).Message.ShouldContain("at most 16");

    private sealed class FixedKeys(int count = 1) : ITokenKeyProvider
    {
        private readonly IReadOnlyList<SigningKey> _keys =
            [.. Enumerable.Range(0, count).Select(i => new SigningKey(i == 0 ? "fixed" : $"fixed-{i}", System.Security.Cryptography.RSA.Create(2048), DateTimeOffset.MinValue))];

        public event EventHandler? KeysChanged { add { } remove { } }

        public IReadOnlyList<SigningKey> GetSigningKeys() => _keys;
    }

    private static async Task<List<StoredKey>> ActiveKeysAsync(TokenServerHost server)
    {
        await using var scope = server.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().StoredKeys
            .Where(key => key.RetiredAt == null).ToListAsync(TestContext.Current.CancellationToken);
    }
}
