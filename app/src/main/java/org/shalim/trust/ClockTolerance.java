package org.shalim.trust;

import java.time.Duration;
import java.time.LocalDate;

/**
 * Clock tolerances decided under question 23 (19 November 2026), applied in
 * stage 5a.
 *
 * <ul>
 *   <li>Signed timestamps are accepted within ±{@link #SIGNED_TIMESTAMP_SKEW}.
 *       {@link LinkStatement} and {@link org.shalim.attestation.Attestation}
 *       use this.</li>
 *   <li>A replay day is accepted within one day either side of the days a run
 *       could ask for: yesterday for a daily run, the past seven days for a
 *       weekly HIGH_RISK batch. So a target answers openings for days from
 *       {@code today - 8} to {@code today}, and nothing outside that.</li>
 * </ul>
 *
 * <p>Time itself should come from NTS-authenticated network time when online
 * and GNSS when offline, and a hub with neither for 24 hours marks itself
 * unsynced. Those are platform sources and arrive with the Android build
 * (stage 7); nothing here reads a clock.
 */
public final class ClockTolerance {

    public static final Duration SIGNED_TIMESTAMP_SKEW = Duration.ofMinutes(10);

    /** One day of skew either side of the replay days a run may ask for. */
    public static final int REPLAY_DAY_SKEW = 1;

    /** Longest look-back a run needs: a weekly batch reaches seven days back. */
    public static final int REPLAY_LOOKBACK_DAYS = 7;

    private ClockTolerance() {
    }

    /** Whether a target should answer for {@code day}, by its own idea of {@code today}. */
    public static boolean replayDayAcceptable(LocalDate day, LocalDate today) {
        if (day == null || today == null) {
            return false;
        }
        LocalDate earliest = today.minusDays(REPLAY_LOOKBACK_DAYS + REPLAY_DAY_SKEW);
        LocalDate latest = today.minusDays(1).plusDays(REPLAY_DAY_SKEW);
        return !day.isBefore(earliest) && !day.isAfter(latest);
    }
}
