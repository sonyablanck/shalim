package org.shalim.discovery;

import java.time.Clock;
import java.util.function.Predicate;
import org.shalim.transport.SyncService;
import org.shalim.trust.WebOfTrust;

/**
 * Who may offer a hub what, when cards and proofs are gossiped (decided 15
 * December 2026: gossip runs between hubs only). Hand {@link #sink} to
 * {@code SyncService.onCard}.
 *
 * <p>Sessions are already limited by {@code HubSessionPolicy}: a hub the
 * receiver has no link with is let in only over the receiver's own Wi-Fi.
 * This policy then decides what a session may carry:
 * <ul>
 *   <li>A hub that is this hub, linked to it, or verified as this hub counts
 *       verification (roots included) may offer any card or proof, which is
 *       how gossip spreads.</li>
 *   <li>Any other session may offer only its own card. A new hub has to be
 *       able to introduce itself, and a hub nobody has checked cannot appear
 *       in search anyway, but it may not carry other hubs' cards or any
 *       proof. That keeps a device that opens a session, or one hub that
 *       was introduced once, from becoming a relay for anything.</li>
 * </ul>
 * Then {@link HubDirectory#accept} verifies the item and this hub's
 * TinyCensor screens it. Admission is about who sent it; it says nothing
 * about the item being good.
 */
public final class GossipPolicy {

    private final String ownKeyFingerprint;
    private final Predicate<String> linked;
    private final HubDirectory directory;
    private final Clock clock;

    /** @param linked whether this hub has an authentication link with the key, either way */
    public GossipPolicy(String ownKeyFingerprint, Predicate<String> linked, HubDirectory directory, Clock clock) {
        this.ownKeyFingerprint = ownKeyFingerprint;
        this.linked = linked;
        this.directory = directory;
        this.clock = clock;
    }

    public static GossipPolicy over(String ownKeyFingerprint, WebOfTrust web, HubDirectory directory, Clock clock) {
        return new GossipPolicy(ownKeyFingerprint,
                fp -> web.outboundTo(fp) != null || web.inboundFrom(fp) != null, directory, clock);
    }

    /** Whether the session key may offer this item. */
    public boolean admits(String senderKeyFingerprint, byte[] item) {
        if (senderKeyFingerprint == null || item == null || directory.isDeviceReplica()) {
            return false;
        }
        int kind = CardGossip.kindOf(item);
        if (kind != CardGossip.KIND_CORE && kind != CardGossip.KIND_PROOF) {
            return false;
        }
        if (relays(senderKeyFingerprint)) {
            return true;
        }
        return kind == CardGossip.KIND_CORE && senderKeyFingerprint.equals(HubCard.claimedIssuer(item));
    }

    private boolean relays(String fp) {
        return fp.equals(ownKeyFingerprint) || linked.test(fp) || directory.verified(clock.instant()).isVerified(fp);
    }

    /** The sink for {@code SyncService.onCard}: admit by sender, then verify and screen on ingest. */
    public SyncService.CardSink sink() {
        return (sender, item) -> admits(sender, item) && directory.accept(item, clock.instant());
    }
}
