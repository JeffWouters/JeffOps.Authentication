using JeffOps.Authentication.Abstractions.Http;
using Microsoft.Extensions.DependencyInjection;

namespace JeffOps.Authentication.Server.Tests;

public sealed class ReturnTargetStoreTests
{
    [Fact]
    public async Task A_reference_is_taken_once_across_instances_sharing_the_database()
    {
        await using var host = await TokenServerHost.StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var replica = host.Services.GetRequiredService<IReturnTargetStore>();
        replica.GetType().Name.ShouldBe("DatabaseReturnTargets");

        // A second instance of the store, as another replica of the token server would have.
        var otherReplica = (IReturnTargetStore)ActivatorUtilities.CreateInstance(host.Services, replica.GetType());
        const string target = "/connect/authorize?jeffops_silent=1&client_id=sq-app";
        var reference = (await replica.SaveAsync(target, host.Time.GetUtcNow().AddMinutes(10), ct)).ShouldNotBeNull();

        var takes = await Task.WhenAll(Enumerable.Range(0, 8).Select(index =>
            (index % 2 == 0 ? replica : otherReplica).TakeAsync(reference, ct).AsTask()));
        takes.Count(taken => taken == target).ShouldBe(1);
        takes.Count(taken => taken is null).ShouldBe(7);
    }

    [Fact]
    public async Task A_reference_expires_and_is_not_returned_even_before_it_is_pruned()
    {
        await using var host = await TokenServerHost.StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var store = host.Services.GetRequiredService<IReturnTargetStore>();
        var reference = (await store.SaveAsync("/connect/authorize?jeffops_silent=1", host.Time.GetUtcNow().AddMinutes(10), ct)).ShouldNotBeNull();

        host.Time.Advance(TimeSpan.FromMinutes(11));

        (await store.TakeAsync(reference, ct)).ShouldBeNull();
    }

    [Fact]
    public async Task An_unknown_or_oversized_reference_is_refused()
    {
        await using var host = await TokenServerHost.StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var store = host.Services.GetRequiredService<IReturnTargetStore>();

        (await store.TakeAsync("does-not-exist", ct)).ShouldBeNull();
        (await store.TakeAsync(new string('x', 200), ct)).ShouldBeNull();
        (await store.TakeAsync(string.Empty, ct)).ShouldBeNull();
    }
}
