using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Infrastructure.Keys;
using JeffOps.Authentication.Infrastructure.Server;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>
/// Which key signs which token while a remote provider (Key Vault) signs (PERF-AUTHN-2): access and ID tokens with the remote
/// key, awaited; refresh tokens and codes with the database store's local key; no ID token on a refresh that doesn't need one.
/// </summary>
public sealed class TokenSigningTests
{
    private const string Scope = "openid profile email offline_access account";

    [Fact]
    public async Task Only_tokens_others_validate_reach_the_remote_key_and_none_waits_on_it()
    {
        var remote = new RemoteKey();
        await using var server = await StartAsync(remote);
        var account = await server.CreateAccountAsync();

        // Authorize: the code is signed locally.
        var (location, verifier) = await server.AuthorizeAsync(account.Id, scope: Scope);
        var code = TokenServerHost.QueryValue(location, "code").ShouldNotBeNull();
        remote.AsyncSigns.ShouldBe(0, "an authorization code is signed with the local key");
        Header(Inner(server, await StoredPayloadAsync(server, code))).Alg.ShouldBe(ServerTokenSigning.LocalAlgorithm);

        // Code exchange: access token and ID token, one remote sign each; the refresh token locally.
        var tokens = await server.TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = TokenServerHost.BffRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        });
        tokens.Status.ShouldBe(HttpStatusCode.OK, tokens.Body.ToString());
        tokens.IdToken.ShouldNotBeNull("the code exchange still gives an ID token");
        remote.AsyncSigns.ShouldBe(2);
        foreach (var signed in new[] { tokens.AccessToken!, tokens.IdToken })
        {
            new JsonWebToken(signed).Alg.ShouldBe(SecurityAlgorithms.RsaSha256);
            new JsonWebToken(signed).Kid.ShouldBe(RemoteKey.KeyId);
            (await ValidatesWithAsync(signed, remote.PublicKey)).ShouldBeTrue("signed by the remote key, as published");
        }

        var refresh = Header(Inner(server, tokens.RefreshToken!));
        refresh.Alg.ShouldBe(ServerTokenSigning.LocalAlgorithm);
        refresh.Kid.ShouldBe(LocalKey(server).KeyId);

        // A refresh narrowed to one API: one access token, no ID token, one remote sign.
        var narrowed = await server.AccountTokenAsync(tokens.RefreshToken!);
        narrowed.Status.ShouldBe(HttpStatusCode.OK, narrowed.Body.ToString());
        narrowed.IdToken.ShouldBeNull("a refresh that narrows the scope without openid gets no ID token");
        narrowed.RefreshToken.ShouldNotBeNull();
        remote.AsyncSigns.ShouldBe(3);

        // A full refresh of a client that still wants one: access and ID token.
        var full = await server.RefreshAsync(narrowed.RefreshToken!);
        full.Status.ShouldBe(HttpStatusCode.OK, full.Body.ToString());
        full.IdToken.ShouldNotBeNull();
        remote.AsyncSigns.ShouldBe(5);

        remote.SyncSigns.ShouldBe(0, "no request thread waited on the remote key");
    }

    [Fact]
    public async Task With_local_signing_off_every_token_is_signed_by_the_remote_key_as_before()
    {
        var remote = new RemoteKey();
        await using var server = await StartAsync(remote, new() { [LocalSigning] = "false" });
        var account = await server.CreateAccountAsync();

        var (location, verifier) = await server.AuthorizeAsync(account.Id, scope: Scope);
        var code = TokenServerHost.QueryValue(location, "code").ShouldNotBeNull();
        var signedCode = Header(Inner(server, await StoredPayloadAsync(server, code)));
        signedCode.Alg.ShouldBe(SecurityAlgorithms.RsaSha256);
        signedCode.Kid.ShouldBe(RemoteKey.KeyId);

        var tokens = await server.TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = TokenServerHost.BffRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        });
        tokens.Status.ShouldBe(HttpStatusCode.OK, tokens.Body.ToString());
        var refresh = Header(Inner(server, tokens.RefreshToken!));
        refresh.Alg.ShouldBe(SecurityAlgorithms.RsaSha256);
        refresh.Kid.ShouldBe(RemoteKey.KeyId);
        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);
        remote.SyncSigns.ShouldBe(0, "remote signatures are awaited with the option off too");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Either_way_refresh_tokens_signed_by_either_key_are_accepted(bool localSigning)
    {
        var remote = new RemoteKey();
        await using var server = await StartAsync(remote, new() { [LocalSigning] = localSigning ? "true" : "false" });
        var account = await server.CreateAccountAsync();
        var first = await server.SignInAsync(account.Id, scope: Scope);
        var second = await server.SignInAsync(account.Id, scope: Scope);

        // One of each kind, from the same genuine tokens: signed by the remote key, and by the local key.
        var remoteSigned = Resign(server, first.RefreshToken!, new SigningCredentials(new RsaSecurityKey(remote.PrivateKey) { KeyId = RemoteKey.KeyId }, SecurityAlgorithms.RsaSha256));
        var localSigned = Resign(server, second.RefreshToken!, new SigningCredentials(LocalKey(server), ServerTokenSigning.LocalAlgorithm));
        Header(Inner(server, localSigned)).Kid.ShouldBe(LocalKey(server).KeyId);

        (await server.RefreshAsync(remoteSigned)).Status.ShouldBe(HttpStatusCode.OK);
        (await server.RefreshAsync(localSigned)).Status.ShouldBe(HttpStatusCode.OK, "switching local signing off refuses nothing issued");
    }

    [Fact]
    public async Task A_client_that_wants_no_identity_token_on_refresh_gets_none_but_still_one_at_sign_in()
    {
        var remote = new RemoteKey();
        await using var server = await StartAsync(remote, new() { ["JeffOps:TokenServer:Clients:0:IdentityTokenOnRefresh"] = "false" });
        var account = await server.CreateAccountAsync();

        var tokens = await server.SignInAsync(account.Id, scope: Scope);
        tokens.IdToken.ShouldNotBeNull();
        var signs = remote.AsyncSigns;

        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);
        refreshed.Status.ShouldBe(HttpStatusCode.OK, refreshed.Body.ToString());
        refreshed.IdToken.ShouldBeNull();
        refreshed.AccessToken.ShouldNotBeNull();
        (remote.AsyncSigns - signs).ShouldBe(1, "the access token only");
    }

    [Fact]
    public async Task A_refresh_that_keeps_openid_in_a_narrowed_scope_still_gets_an_identity_token()
    {
        await using var server = await StartAsync(new RemoteKey());
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);

        var refreshed = await server.TokenAsync(new()
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = tokens.RefreshToken!,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
            ["scope"] = "openid account",
        });

        refreshed.Status.ShouldBe(HttpStatusCode.OK, refreshed.Body.ToString());
        refreshed.IdToken.ShouldNotBeNull();
    }

    [Fact]
    public async Task A_refresh_token_signed_with_the_remote_key_before_the_change_still_redeems()
    {
        var remote = new RemoteKey();
        await using var server = await StartAsync(remote);
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);

        // The same refresh token as issued before the change: the remote key's signature instead of the local one.
        var before = Resign(server, tokens.RefreshToken!, new SigningCredentials(new RsaSecurityKey(remote.PrivateKey) { KeyId = RemoteKey.KeyId }, SecurityAlgorithms.RsaSha256));
        Header(Inner(server, before)).Kid.ShouldBe(RemoteKey.KeyId);

        var refreshed = await server.RefreshAsync(before);

        refreshed.Status.ShouldBe(HttpStatusCode.OK, refreshed.Body.ToString());
        refreshed.AccessToken.ShouldNotBeNull();
    }

    [Fact]
    public async Task A_refresh_token_signed_with_any_other_key_is_refused()
    {
        await using var server = await StartAsync(new RemoteKey());
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);
        using var stranger = RSA.Create(2048);

        // Another RSA key under the remote key's id, and another symmetric key under the local key's id.
        var wrongRemote = Resign(server, tokens.RefreshToken!, new SigningCredentials(new RsaSecurityKey(stranger) { KeyId = RemoteKey.KeyId }, SecurityAlgorithms.RsaSha256));
        var wrongLocal = Resign(server, tokens.RefreshToken!, new SigningCredentials(
            new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(64)) { KeyId = LocalKey(server).KeyId }, ServerTokenSigning.LocalAlgorithm));

        (await server.RefreshAsync(wrongRemote)).Error.ShouldBe("invalid_grant");
        (await server.RefreshAsync(wrongLocal)).Error.ShouldBe("invalid_grant");
        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK, "the genuine token was untouched by the attempts");
    }

    [Fact]
    public async Task An_access_token_signed_with_the_local_key_is_refused_everywhere_and_the_local_key_is_never_published()
    {
        await using var server = await StartAsync(new RemoteKey());
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);
        (await server.SendAsync(HttpMethod.Get, "account/pats", tokens.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);

        // The genuine access token's header and payload (its token entry included), signed with the local key.
        var local = LocalKey(server);
        var forged = ResignJws(tokens.AccessToken!, new SigningCredentials(local, ServerTokenSigning.LocalAlgorithm));
        new JsonWebToken(forged).Typ.ShouldBe("at+jwt");

        (await server.SendAsync(HttpMethod.Get, "account/pats", forged)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await server.SendAsync(HttpMethod.Get, "connect/userinfo", forged)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        var options = server.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
        options.SigningCredentials.ShouldAllBe(credentials => credentials.Key is AsymmetricSecurityKey, "the local key is no signing credential");
        var jwks = await server.Client.GetStringAsync(new Uri(".well-known/jwks", UriKind.Relative), TestContext.Current.CancellationToken);
        JsonDocument.Parse(jwks).RootElement.GetProperty("keys").EnumerateArray().Select(key => key.GetProperty("kid").GetString())
            .ShouldBe([RemoteKey.KeyId]);
    }

    [Fact]
    public async Task A_local_signature_on_a_token_that_claims_to_be_an_access_token_in_its_payload_is_refused()
    {
        await using var server = await StartAsync(new RemoteKey());
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);
        await AllowIntrospectionAsync(server);

        // The genuine access token's payload with token_usage=access_token (which OpenIddict reads as the type), a refresh
        // token's header type (so the local key would be offered), signed with the local key.
        var genuine = new JsonWebToken(tokens.AccessToken!);
        var payload = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Base64UrlEncoder.DecodeBytes(genuine.EncodedPayload))!;
        payload["token_usage"] = JsonSerializer.SerializeToElement("access_token");
        var forged = new JsonWebTokenHandler().CreateToken(JsonSerializer.Serialize(payload),
            new SigningCredentials(LocalKey(server), ServerTokenSigning.LocalAlgorithm), new Dictionary<string, object> { ["typ"] = "oi_reft+jwt" });

        (await IntrospectAsync(server, forged)).GetProperty("active").GetBoolean().ShouldBeFalse();
        (await server.SendAsync(HttpMethod.Get, "account/pats", forged)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await server.SendAsync(HttpMethod.Get, "connect/userinfo", forged)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await IntrospectAsync(server, tokens.AccessToken!)).GetProperty("active").GetBoolean().ShouldBeTrue("the genuine one still is");
    }

    [Fact]
    public async Task A_locally_signed_refresh_token_is_introspected_as_active_and_once_revoked_is_inactive_and_refused()
    {
        await using var server = await StartAsync(new RemoteKey());
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);
        Header(Inner(server, tokens.RefreshToken!)).Alg.ShouldBe(ServerTokenSigning.LocalAlgorithm);
        await AllowIntrospectionAsync(server);

        (await IntrospectAsync(server, tokens.RefreshToken!)).GetProperty("active").GetBoolean().ShouldBeTrue("a live refresh token");

        var revoked = await PostAsync(server, "connect/revoke", tokens.RefreshToken!);
        revoked.StatusCode.ShouldBe(HttpStatusCode.OK, await revoked.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        (await IntrospectAsync(server, tokens.RefreshToken!)).GetProperty("active").GetBoolean().ShouldBeFalse("revoked");
        (await server.RefreshAsync(tokens.RefreshToken!)).Error.ShouldBe("invalid_grant", "revoking it took effect");
    }

    [Fact]
    public async Task A_refresh_token_signed_with_a_stranger_key_is_not_active_at_introspection()
    {
        await using var server = await StartAsync(new RemoteKey());
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);
        var forged = Resign(server, tokens.RefreshToken!, new SigningCredentials(
            new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(64)) { KeyId = LocalKey(server).KeyId }, ServerTokenSigning.LocalAlgorithm));
        await AllowIntrospectionAsync(server);

        (await IntrospectAsync(server, forged)).GetProperty("active").GetBoolean().ShouldBeFalse();
        (await IntrospectAsync(server, tokens.RefreshToken!)).GetProperty("active").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public void The_local_key_depends_only_on_the_private_key_not_on_how_it_was_encoded_or_imported()
    {
        using var original = RSA.Create(2048);
        var parameters = original.ExportParameters(includePrivateParameters: true);
        using var imported = RSA.Create();
        imported.ImportParameters(parameters);
        using var fromPkcs8 = RSA.Create();
        fromPkcs8.ImportPkcs8PrivateKey(original.ExportPkcs8PrivateKey(), out _);
        using var other = RSA.Create(2048);

        var derived = DatabaseKeyStore.ServerSigningKey("k1", original);

        derived.KeyId.ShouldBe("k1.server");
        derived.Key.Length.ShouldBe(64);
        DatabaseKeyStore.ServerSigningKey("k1", imported).Key.ShouldBe(derived.Key, "the same parameters give the same key");
        DatabaseKeyStore.ServerSigningKey("k1", fromPkcs8).Key.ShouldBe(derived.Key, "the encoding the key was stored in doesn't matter");
        DatabaseKeyStore.ServerSigningKey("k1", other).Key.ShouldNotBe(derived.Key);
    }

    private static Task<HttpResponseMessage> PostAsync(TokenServerHost server, string path, string token) =>
        server.Client.PostAsync(new Uri(path, UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = token,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        }), TestContext.Current.CancellationToken);

    /// <summary>No configured client may introspect (the seeder grants it to none): the test lets the BFF client.</summary>
    private static async Task AllowIntrospectionAsync(TokenServerHost server)
    {
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictApplicationManager>();
            var application = (await applications.FindByClientIdAsync(TokenServerHost.BffClient, TestContext.Current.CancellationToken)).ShouldNotBeNull();
            var descriptor = new OpenIddict.Abstractions.OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, TestContext.Current.CancellationToken);
            descriptor.Permissions.Add(OpenIddict.Abstractions.OpenIddictConstants.Permissions.Endpoints.Introspection);
            await applications.UpdateAsync(application, descriptor, TestContext.Current.CancellationToken);
        }

        server.Services.GetRequiredService<ClientSnapshots>().Forget(TokenServerHost.BffClient);
    }

    private static async Task<JsonElement> IntrospectAsync(TokenServerHost server, string token)
    {
        var response = await PostAsync(server, "connect/introspect", token);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        return JsonDocument.Parse(body).RootElement.Clone();
    }

    [Fact]
    public async Task While_the_database_signs_everything_its_signing_key_still_signs_refresh_tokens()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, scope: Scope);

        var store = server.Services.GetRequiredService<DatabaseKeyStore>();
        var refresh = Header(Inner(server, tokens.RefreshToken!));
        refresh.Alg.ShouldBe(SecurityAlgorithms.RsaSha256);
        refresh.Kid.ShouldBe(store.GetSigningKeys().Single().KeyId);
        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task A_logout_token_is_signed_by_the_remote_key_without_waiting_on_it()
    {
        var remote = new RemoteKey();
        await using var server = await StartAsync(remote);
        var sender = server.Services.GetRequiredService<BackchannelLogoutSender>();

        var token = await sender.CreateLogoutTokenAsync("bff", "subject", "sid-1", TestContext.Current.CancellationToken);

        (await ValidatesWithAsync(token, remote.PublicKey)).ShouldBeTrue();
        new JsonWebToken(token).Typ.ShouldBe("logout+jwt");
        remote.AsyncSigns.ShouldBe(1);
        remote.SyncSigns.ShouldBe(0);
    }

    /// <summary>A server signing with <paramref name="remote"/>, local signing on unless the settings say otherwise.</summary>
    private static Task<TokenServerHost> StartAsync(RemoteKey remote, Dictionary<string, string?>? settings = null)
    {
        settings = new Dictionary<string, string?>(settings ?? []);
        settings.TryAdd(LocalSigning, "true");
        return TokenServerHost.StartAsync(settings, configure: builder => builder.Services.AddSingleton<ITokenKeyProvider>(remote));
    }

    private const string LocalSigning = "JeffOps:TokenServer:LocalServerTokenSigning";

    private static SymmetricSecurityKey LocalKey(TokenServerHost server) =>
        server.Services.GetRequiredService<DatabaseKeyStore>().GetServerTokenSigningKeys()[0];

    private static JsonWebToken Header(string jws) => new(jws);

    /// <summary>The token a reference (an authorization code) stands for, as stored.</summary>
    private static async Task<string> StoredPayloadAsync(TokenServerHost server, string reference)
    {
        await using var scope = server.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictTokenManager>();
        var token = (await tokens.FindByReferenceIdAsync(reference, TestContext.Current.CancellationToken)).ShouldNotBeNull();
        return (await tokens.GetPayloadAsync(token, TestContext.Current.CancellationToken)).ShouldNotBeNull();
    }

    /// <summary>The signed token inside an encrypted one.</summary>
    private static string Inner(TokenServerHost server, string jwe)
    {
        var options = server.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
        return new JsonWebTokenHandler().DecryptToken(new JsonWebToken(jwe), new TokenValidationParameters
        {
            TokenDecryptionKeys = [.. options.EncryptionCredentials.Select(credentials => credentials.Key)],
        });
    }

    /// <summary>The encrypted token <paramref name="jwe"/> with its inner token signed by <paramref name="signing"/> instead.</summary>
    private static string Resign(TokenServerHost server, string jwe, SigningCredentials signing)
    {
        var options = server.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
        var handler = new JsonWebTokenHandler();
        var outer = new JsonWebToken(jwe);
        var inner = ResignJws(Inner(server, jwe), signing);
        var header = new Dictionary<string, object>(StringComparer.Ordinal);
        if (outer.TryGetHeaderValue<string>("typ", out var typ))
        {
            header["typ"] = typ;
        }

        if (outer.TryGetHeaderValue<string>("cty", out var cty))
        {
            header["cty"] = cty;
        }

        return handler.EncryptToken(inner, options.EncryptionCredentials[0], header);
    }

    /// <summary>The signed token <paramref name="jws"/>, same header type and payload, signed by <paramref name="signing"/>.</summary>
    private static string ResignJws(string jws, SigningCredentials signing)
    {
        var token = new JsonWebToken(jws);
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(token.EncodedPayload));
        return new JsonWebTokenHandler().CreateToken(payload, signing, new Dictionary<string, object> { ["typ"] = token.Typ });
    }

    private static async Task<bool> ValidatesWithAsync(string token, RSA publicKey) =>
        (await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            IssuerSigningKey = new RsaSecurityKey(publicKey) { KeyId = RemoteKey.KeyId },
        })).IsValid;

    /// <summary>A signing key provider whose key signs "remotely": counted, awaited or (refused path) blocking.</summary>
    private sealed class RemoteKey : ITokenKeyProvider
    {
        public const string KeyId = "remote-v1";

        private readonly CountingRsa _rsa;

        public RemoteKey()
        {
            PrivateKey = RSA.Create(2048);
            PublicKey = RSA.Create();
            PublicKey.ImportParameters(PrivateKey.ExportParameters(false));
            _rsa = new CountingRsa(PrivateKey);
        }

        public event EventHandler? KeysChanged { add { } remove { } }

        public RSA PrivateKey { get; }

        public RSA PublicKey { get; }

        public int AsyncSigns => _rsa.AsyncSigns;

        public int SyncSigns => _rsa.SyncSigns;

        public IReadOnlyList<SigningKey> GetSigningKeys() => [new SigningKey(KeyId, _rsa, DateTimeOffset.MinValue)];
    }

    private sealed class CountingRsa : RSA, IRemoteSigner
    {
        private readonly RSA _key;
        private int _async;
        private int _sync;

        public CountingRsa(RSA key)
        {
            _key = key;
            KeySizeValue = key.KeySize;
            LegalKeySizesValue = [new KeySizes(key.KeySize, key.KeySize, 0)];
        }

        public int AsyncSigns => Volatile.Read(ref _async);

        public int SyncSigns => Volatile.Read(ref _sync);

        public override RSAParameters ExportParameters(bool includePrivateParameters) =>
            includePrivateParameters ? throw new CryptographicException("The private key stays remote.") : _key.ExportParameters(false);

        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
        {
            Interlocked.Increment(ref _sync);
            return _key.SignHash(hash, hashAlgorithm, padding);
        }

        public async Task<byte[]> SignHashAsync(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding, CancellationToken cancellationToken)
        {
            await Task.Yield();
            Interlocked.Increment(ref _async);
            return _key.SignHash(hash, hashAlgorithm, padding);
        }

        public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) =>
            _key.VerifyHash(hash, signature, hashAlgorithm, padding);

        public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding) => _key.Encrypt(data, padding);

        public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding) => throw new NotSupportedException();
    }
}
