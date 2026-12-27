using System;
using System.Diagnostics;

namespace SsdpCore
{
    /// <summary>
    /// Decides when an event that can repeat with every packet gets a log line: the first
    /// one does, and after that at most one per interval. The caller is told how many
    /// events went unwritten since the last line, so the next line can carry the count.
    /// </summary>
    internal sealed class LogThrottle
    {
        private static readonly Stopwatch _uptime = Stopwatch.StartNew();

        private readonly long _intervalMs;
        private readonly Func<long> _nowMs;
        private readonly object _lock = new object();
        private bool _written;
        private long _lastWrittenMs;
        private int _heldBack;

        /// <param name="intervalMs">The shortest time between two written lines.</param>
        /// <param name="nowMs">A millisecond clock that never goes backwards. Null uses the process's own.</param>
        public LogThrottle(int intervalMs = 60000, Func<long> nowMs = null)
        {
            _intervalMs = intervalMs;
            _nowMs = nowMs ?? (() => _uptime.ElapsedMilliseconds);
        }

        /// <summary>
        /// Call once per event. True when the caller should write its line now;
        /// <paramref name="heldBack"/> is then the number of events since the last written
        /// line that were not written. False counts this event as held back.
        /// </summary>
        public bool ShouldLog(out int heldBack)
        {
            var now = _nowMs();
            lock (_lock)
            {
                if (_written && now - _lastWrittenMs < _intervalMs)
                {
                    _heldBack++;
                    heldBack = 0;
                    return false;
                }

                _written = true;
                _lastWrittenMs = now;
                heldBack = _heldBack;
                _heldBack = 0;
                return true;
            }
        }

        /// <summary>The words a line adds about the events held back before it, or nothing when there were none.</summary>
        public static string Suffix(int heldBack)
        {
            return heldBack > 0 ? $" ({heldBack} more since the last report)" : "";
        }
    }
}
