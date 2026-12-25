using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Counts the protocol endpoints' 429 answers per limit and logs them as one line per window, not one per request: a flood
/// of refused requests must not become a flood of log lines (D34). The first refusal in a window logs that the limit is
/// refusing, with how many the previous window refused; the window's own count follows with the next window's first line.
/// </summary>
internal sealed partial class RateLimitRefusals(TimeProvider time, ILogger<RateLimitRefusals> logger)
{
    private readonly ConcurrentDictionary<string, Window> _windows = new(StringComparer.Ordinal);

    /// <summary>Counts one refusal under <paramref name="limit"/>, whose windows last <paramref name="length"/>.</summary>
    public void Count(string limit, TimeSpan length)
    {
        var ticks = Math.Max(length.Ticks, TimeSpan.TicksPerSecond);
        var now = time.GetUtcNow().UtcTicks;
        var start = now - (now % ticks);
        var window = _windows.GetOrAdd(limit, static _ => new Window());

        long previous;
        lock (window)
        {
            if (window.Start == start)
            {
                window.Count++;
                return;
            }

            // The previous window's count, if it was the one just before; an older one was logged at its own start.
            previous = window.Start == start - ticks ? window.Count : 0;
            window.Start = start;
            window.Count = 1;
        }

        LogRefusing(logger, limit, new DateTimeOffset(start, TimeSpan.Zero), TimeSpan.FromTicks(ticks), previous);
    }

    [LoggerMessage(EventId = 8805, Level = LogLevel.Warning, Message = "rate_limit_refused limit={Limit} window_start={WindowStart:o} window={Window} previous_window_refused={PreviousWindowRefused}")]
    private static partial void LogRefusing(ILogger logger, string limit, DateTimeOffset windowStart, TimeSpan window, long previousWindowRefused);

    private sealed class Window
    {
        public long Start = long.MinValue;
        public long Count;
    }
}
