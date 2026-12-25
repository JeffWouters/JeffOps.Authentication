using JeffOps.Authentication.Application;
using JeffOps.Authentication.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace JeffOps.Authentication.Server.Tests;

// Review M3: the refresh, refresh-reuse, DPoP and device-flow tests once more, as production runs with local signing on: a
// remote (Key Vault-like) key signs access and ID tokens, the local key refresh tokens, codes, device and user codes.

/// <summary><see cref="RefreshTests"/> (refresh, reuse) with local signing on.</summary>
public sealed class RefreshTestsWithLocalSigning : RefreshTests
{
    protected override ServerKeys Keys => ServerKeys.RemoteWithLocalSigning;

    [Fact]
    public async Task These_servers_sign_with_the_remote_key_and_local_signing_on()
    {
        await using var server = await TokenServerHost.StartAsync(keys: Keys);

        server.Services.GetRequiredService<ITokenKeyProvider>().ShouldBeOfType<RemoteKey>();
        server.Services.GetRequiredService<IOptions<TokenServerOptions>>().Value.LocalServerTokenSigning.ShouldBeTrue();
    }
}

/// <summary><see cref="SecurityEventsTests"/> (refresh reuse as a security event) with local signing on.</summary>
public sealed class SecurityEventsTestsWithLocalSigning : SecurityEventsTests
{
    protected override ServerKeys Keys => ServerKeys.RemoteWithLocalSigning;
}

/// <summary><see cref="DpopServerTests"/> with local signing on.</summary>
public sealed class DpopServerTestsWithLocalSigning : DpopServerTests
{
    protected override ServerKeys Keys => ServerKeys.RemoteWithLocalSigning;
}

/// <summary><see cref="HardeningTests"/> (device flow, PAR, client assertions) with local signing on.</summary>
public sealed class HardeningTestsWithLocalSigning : HardeningTests
{
    protected override ServerKeys Keys => ServerKeys.RemoteWithLocalSigning;
}
