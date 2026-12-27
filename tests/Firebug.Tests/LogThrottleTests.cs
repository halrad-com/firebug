using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// The rule that keeps an event that can repeat with every packet from writing a log line
/// every time. Driven with a clock the test sets.
/// </summary>
public class LogThrottleTests
{
    [Fact]
    public void TheFirstEventIsWritten_TheRestOfTheIntervalIsCounted_AndTheNextLineCarriesTheCount()
    {
        long now = 0;
        var throttle = new LogThrottle(intervalMs: 60000, nowMs: () => now);

        Assert.True(throttle.ShouldLog(out var heldBack));
        Assert.Equal(0, heldBack);

        for (var i = 0; i < 500; i++)
        {
            now += 100;
            Assert.False(throttle.ShouldLog(out _));
        }

        now = 60000;
        Assert.True(throttle.ShouldLog(out heldBack));
        Assert.Equal(500, heldBack);

        now = 60001;
        Assert.False(throttle.ShouldLog(out _));

        now = 120000;
        Assert.True(throttle.ShouldLog(out heldBack));
        Assert.Equal(1, heldBack);
    }

    [Fact]
    public void TheCountIsOnlyNamedWhenThereIsOne()
    {
        Assert.Equal("", LogThrottle.Suffix(0));
        Assert.Contains("12", LogThrottle.Suffix(12));
    }
}
