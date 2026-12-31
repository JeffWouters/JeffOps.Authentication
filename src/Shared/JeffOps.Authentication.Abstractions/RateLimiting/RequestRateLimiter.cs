using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace JeffOps.Authentication.Abstractions.RateLimiting;

/// <summary>A number of requests allowed per window.</summary>
public sealed class RateLimit
{
    /// <summary>Creates an empty limit, for configuration binding.</summary>
    public RateLimit()
    {
    }

    /// <summary>Creates a limit of <paramref name="permitLimit"/> requests per <paramref name="window"/>.</summary>
    public RateLimit(int permitLimit, TimeSpan window)
    {
        PermitLimit = permitLimit;
        Window = window;
    }

    /// <summary>How many requests a window allows.</summary>
    public int PermitLimit { get; set; }

    /// <summary>The window's length.</summary>
    public TimeSpan Window { get; set; }
}

/// <summary>
/// Rate limits of the token server's endpoints (docs/DESIGN.md §16, D28). On by default. Each limit counts per partition
/// (client address, account, recipient, client, SCIM token) in fixed windows, per instance: with several instances a
/// partition gets that many requests at each. Bound from <see cref="SectionName"/>.
/// </summary>
public sealed class RateLimitOptions
{
    /// <summary>The configuration section the options bind from.</summary>
    public const string SectionName = "JeffOps:RateLimiting";

    /// <summary>Whether the limits apply. Default: true.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Password, code and passkey sign-in attempts from one client address. Default: 120 a minute (an office behind one
    /// address signs in together; each password check costs a hash).
    /// </summary>
    public RateLimit SignInPerAddress { get; set; } = new(120, TimeSpan.FromMinutes(1));

    /// <summary>Password sign-in attempts for one account (email address). Default: 10 a minute.</summary>
    public RateLimit SignInPerAccount { get; set; } = new(10, TimeSpan.FromMinutes(1));

    /// <summary>Requests that send mail (registration, verification, password reset, sign-in codes) from one address. Default: 20 an hour.</summary>
    public RateLimit MailPerAddress { get; set; } = new(20, TimeSpan.FromHours(1));

    /// <summary>Requests that send mail to one email address. Default: 5 an hour.</summary>
    public RateLimit MailPerRecipient { get; set; } = new(5, TimeSpan.FromHours(1));

    /// <summary>
    /// Protocol requests (authorize, token, PAR, device, introspection, revocation, …) from one address, an IPv6 caller counted
    /// by its /48. Default: 600 a minute.
    /// </summary>
    public RateLimit ProtocolPerAddress { get; set; } = new(600, TimeSpan.FromMinutes(1));

    /// <summary>Protocol requests of one confidential client, counted once its credentials are verified. Default: 3,000 a minute.</summary>
    public RateLimit ProtocolPerClient { get; set; } = new(3_000, TimeSpan.FromMinutes(1));

    /// <summary>
    /// Protocol requests naming one client from one address, whatever credentials they carry; a name this server has no
    /// client for counts as one unknown client. Below <see cref="ProtocolPerAddress"/>, so it binds. Default: 300 a minute.
    /// </summary>
    public RateLimit ProtocolPerClientAddress { get; set; } = new(300, TimeSpan.FromMinutes(1));

    /// <summary>
    /// Pushed authorization requests and device authorization requests of one public client from one address (an IPv6 caller
    /// counted by its /48, which one subscriber is often given), counted before
    /// <see cref="StoringPerPublicClient"/> so one caller can't use that up for everyone. Default: 10 a minute.
    /// </summary>
    public RateLimit StoringPerClientAddress { get; set; } = new(10, TimeSpan.FromMinutes(1));

    /// <summary>
    /// Valid pushed authorization requests and device authorization requests of one public client, from all addresses
    /// together: each stores a row until it is swept (docs/DESIGN.md §7.3.2 has the arithmetic). Default: 60 a minute.
    /// </summary>
    public RateLimit StoringPerPublicClient { get; set; } = new(60, TimeSpan.FromMinutes(1));

    /// <summary>
    /// Sign-ins started at an upstream provider (<c>signin/{provider}</c>) from one address, an IPv6 caller counted by its /48.
    /// A long return target is stored for them (the state carries a reference). The limit counts them in the storing table, and a new address is refused when that table is full.
    /// Default: 10 a minute.
    /// </summary>
    public RateLimit UpstreamSignInsPerAddress { get; set; } = new(10, TimeSpan.FromMinutes(1));

    /// <summary>SCIM requests with one bearer token. Default: 1,200 a minute.</summary>
    public RateLimit ScimPerToken { get; set; } = new(1_200, TimeSpan.FromMinutes(1));
}

/// <summary>
/// Counts requests per partition in fixed windows and says whether one more is allowed. In memory, per instance; bounded:
/// past <see cref="MaxPartitions"/> live partitions, new ones aren't counted (the per-address limits, of which there are
/// as many as clients, still apply), except for limits on what requests store, which then refuse. Limits on what requests
/// store keep their partitions in a table of their own, so the other limits can't fill it and make them refuse everyone.
/// Partitions are held by a 128-bit hash of their name, so memory is bounded by their count alone. Windows that ended are
/// dropped once a minute.
/// </summary>
public sealed class RequestRateLimiter(TimeProvider time)
{
    /// <summary>The most partitions counted at once.</summary>
    public const int MaxPartitions = 200_000;

    /// <summary>
    /// The longest value a limit counts by as it is (an email address can be 320 characters): a longer one is counted by
    /// its SHA-256 instead (<see cref="RateLimitPartitions.Bounded"/>).
    /// </summary>
    public const int MaxValueLength = 320;

    private static readonly long SweepInterval = TimeSpan.TicksPerMinute;

    /// <summary>How many partitions are counted now.</summary>
    public int PartitionCount => _counters.Count;

    /// <summary>How many partitions of limits on what requests store are counted now.</summary>
    public int StoringPartitionCount => _storing.Count;

    // Partitions are kept by a 128-bit hash of their name, so each costs the same whatever the name's length.
    private readonly ConcurrentDictionary<UInt128, Counter> _counters = new();
    private readonly ConcurrentDictionary<UInt128, Counter> _storing = new();
    private long _nextSweep;

    /// <summary>
    /// Counts one request in <paramref name="partition"/> under <paramref name="limit"/>. False when the window's limit is
    /// reached; <paramref name="retryAfter"/> is then the time until the window ends.
    /// </summary>
    public bool TryAcquire(RateLimit limit, string partition, out TimeSpan retryAfter) =>
        TryAcquire(limit, partition, out retryAfter, refuseWhenFull: false);

    /// <summary>
    /// <see cref="TryAcquire(RateLimit, string, out TimeSpan)"/>, and with <paramref name="refuseWhenFull"/> a new partition
    /// is refused rather than let through uncounted while <see cref="MaxPartitions"/> are counted: for limits on what
    /// requests make the server store. Those are counted in their own table (<see cref="StoringPartitionCount"/>).
    /// </summary>
    public bool TryAcquire(RateLimit limit, string partition, out TimeSpan retryAfter, bool refuseWhenFull)
    {
        ArgumentNullException.ThrowIfNull(limit);
        ArgumentNullException.ThrowIfNull(partition);
        retryAfter = TimeSpan.Zero;
        if (limit.PermitLimit <= 0 || limit.Window <= TimeSpan.Zero)
        {
            return true;
        }

        var now = time.GetUtcNow().UtcTicks;
        Sweep(now);

        var counters = refuseWhenFull ? _storing : _counters;
        var key = KeyOf(partition);
        if (!counters.TryGetValue(key, out var counter))
        {
            if (counters.Count >= MaxPartitions)
            {
                retryAfter = limit.Window;
                return !refuseWhenFull;
            }

            counter = counters.GetOrAdd(key, static _ => new Counter());
        }

        lock (counter)
        {
            var window = limit.Window.Ticks;
            if (now >= counter.EndsAt)
            {
                counter.EndsAt = now - (now % window) + window;
                counter.Count = 0;
            }

            if (counter.Count >= limit.PermitLimit)
            {
                retryAfter = TimeSpan.FromTicks(counter.EndsAt - now);
                return false;
            }

            counter.Count++;
            return true;
        }
    }

    private static UInt128 KeyOf(string partition)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.UTF8.GetBytes(partition), hash);
        return BinaryPrimitives.ReadUInt128LittleEndian(hash);
    }

    private void Sweep(long now)
    {
        var due = Interlocked.Read(ref _nextSweep);
        if (now < due || Interlocked.CompareExchange(ref _nextSweep, now + SweepInterval, due) != due)
        {
            return;
        }

        foreach (var counters in new[] { _counters, _storing })
        {
            foreach (var entry in counters)
            {
                if (Volatile.Read(ref entry.Value.EndsAt) <= now)
                {
                    counters.TryRemove(entry);
                }
            }
        }
    }

    private sealed class Counter
    {
        public long EndsAt;
        public int Count;
    }
}

/// <summary>Partition names for <see cref="RequestRateLimiter"/>: the limit's kind and the value counted, never mixed up.</summary>
public static class RateLimitPartitions
{
    /// <summary>The partition of <paramref name="value"/> for <paramref name="kind"/>, such as <c>signin-account</c>.</summary>
    public static string For(string kind, string? value) => kind + "\n" + (value ?? string.Empty);

    /// <summary>
    /// The partition of a value a request supplies (an email address, normalized by the caller): itself up to
    /// <see cref="RequestRateLimiter.MaxValueLength"/> characters, otherwise the SHA-256 (hex) of the whole value, so each
    /// value still counts on its own and no request makes the limiter hold a name of its choosing.
    /// </summary>
    public static string Bounded(string kind, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Length <= RequestRateLimiter.MaxValueLength
            ? For(kind, value)
            : For(kind, "\0sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value))));
    }
}
