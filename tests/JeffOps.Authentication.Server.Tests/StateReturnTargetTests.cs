using System.Collections.Concurrent;
using JeffOps.Authentication.Abstractions.Http;
using JeffOps.Authentication.Endpoints.Features.Federation;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>An in-memory store for the return-target rules; the database store has its own tests.</summary>
internal sealed class MemoryReturnTargets : IReturnTargetStore
{
    private readonly ConcurrentDictionary<string, string> _targets = new();

    public int Saved => _targets.Count;

    public ValueTask<string?> SaveAsync(string target, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        var id = Guid.NewGuid().ToString("N");
        _targets[id] = target;
        return ValueTask.FromResult<string?>(id);
    }

    public ValueTask<string?> TakeAsync(string reference, CancellationToken cancellationToken) =>
        ValueTask.FromResult(_targets.TryRemove(reference, out var target) ? target : null);
}

public sealed class StateReturnTargetTests
{
    private static readonly TimeProvider Clock = TimeProvider.System;

    [Fact]
    public async Task A_short_return_target_is_kept_as_it_is()
    {
        const string local = "/?tab=people&x=1";
        var store = new MemoryReturnTargets();
        (await FederationEndpoints.StateReturnTargetAsync(local, store, Clock, CancellationToken.None)).ShouldBe(local);
        store.Saved.ShouldBe(0);
    }

    [Fact]
    public async Task A_long_plain_page_keeps_only_its_path()
    {
        var local = "/partner/customers?" + new string('a', FederationEndpoints.MaxStateReturnLength) + "#frag";
        var store = new MemoryReturnTargets();
        (await FederationEndpoints.StateReturnTargetAsync(local, store, Clock, CancellationToken.None)).ShouldBe("/partner/customers");
        store.Saved.ShouldBe(0);
    }

    [Fact]
    public async Task A_long_return_target_without_query_or_fragment_is_kept_whole()
    {
        var local = "/" + new string('p', FederationEndpoints.MaxStateReturnLength);
        var store = new MemoryReturnTargets();
        (await FederationEndpoints.StateReturnTargetAsync(local, store, Clock, CancellationToken.None)).ShouldBe(local);
    }

    [Fact]
    public async Task A_long_silent_return_target_is_kept_on_the_server_and_the_state_carries_a_reference()
    {
        var local = "/connect/authorize?jeffops_silent=1&client_id=sq-app&" + new string('z', FederationEndpoints.MaxStateReturnLength);
        var store = new MemoryReturnTargets();

        var state = (await FederationEndpoints.StateReturnTargetAsync(local, store, Clock, CancellationToken.None)).ShouldNotBeNull();

        state.ShouldStartWith(FederationEndpoints.ReturnReferencePrefix);
        state.Length.ShouldBeLessThan(FederationEndpoints.MaxStateReturnLength);
        var reference = state[FederationEndpoints.ReturnReferencePrefix.Length..];
        (await store.TakeAsync(reference, CancellationToken.None)).ShouldBe(local);
    }

    [Fact]
    public async Task A_reference_is_single_use()
    {
        var local = "/connect/authorize?client_id=sq-app&" + new string('z', FederationEndpoints.MaxStateReturnLength);
        var store = new MemoryReturnTargets();
        var state = (await FederationEndpoints.StateReturnTargetAsync(local, store, Clock, CancellationToken.None)).ShouldNotBeNull();
        var reference = state[FederationEndpoints.ReturnReferencePrefix.Length..];

        (await store.TakeAsync(reference, CancellationToken.None)).ShouldBe(local);
        (await store.TakeAsync(reference, CancellationToken.None)).ShouldBeNull();
    }
}

public sealed class StateReturnTargetEncodedNameTests
{
    [Theory]
    [InlineData("/connect/authorize?%6aeffops_silent=1&")]
    [InlineData("/connect/authorize?clien%74_id=sq-app&")]
    [InlineData("/connect/authorize?JEFFOPS_SILENT=1&")]
    public async Task A_percent_encoded_decision_name_is_kept_on_the_server(string prefix)
    {
        var local = prefix + new string('z', FederationEndpoints.MaxStateReturnLength);
        var store = new MemoryReturnTargets();
        var state = (await FederationEndpoints.StateReturnTargetAsync(local, store, TimeProvider.System, CancellationToken.None)).ShouldNotBeNull();
        state.ShouldStartWith(FederationEndpoints.ReturnReferencePrefix);
    }

    [Fact]
    public async Task A_long_plain_page_with_an_encoded_harmless_value_is_still_cut()
    {
        var local = "/partner?q=%41" + new string('z', FederationEndpoints.MaxStateReturnLength);
        var store = new MemoryReturnTargets();
        (await FederationEndpoints.StateReturnTargetAsync(local, store, TimeProvider.System, CancellationToken.None)).ShouldBe("/partner");
    }
}
