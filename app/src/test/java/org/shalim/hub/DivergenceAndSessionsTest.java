package org.shalim.hub;

import java.time.Duration;
import org.shalim.testing.Check;
import org.shalim.testing.TrustFixture;
import org.shalim.transport.Transport;
import org.shalim.trust.HubSessionPolicy;

/** Stage 5b: two-step quarantine on censor divergence, and who may open a session. */
public final class DivergenceAndSessionsTest {

    private DivergenceAndSessionsTest() {
    }

    public static void testOneReportFlagsAdminsAndAConfirmationQuarantines() {
        TrustFixture t = new TrustFixture();
        HubAdministration admin = t.b.admin();
        CensorIntegrity first = admin.onPeerDivergence("ab".repeat(32), "replica-1");
        Check.equal(CensorIntegrity.State.PEER_DIVERGENCE_REPORTED, first.getState(), "first report");
        Check.isFalse(first.requiresRestriction(), "members are not restricted yet");
        Check.isTrue(t.b.hub.getLog().getEntries().stream()
                .anyMatch(e -> e.getType() == HubLog.EventType.CENSOR_DIVERGENCE_REPORTED), "admins are told");
        Check.equal(CensorIntegrity.State.PEER_DIVERGENCE_REPORTED,
                admin.onPeerDivergence("ab".repeat(32), "replica-1").getState(),
                "the same replica again at once is not a confirmation");
        t.clock.advance(Duration.ofHours(2));
        CensorIntegrity confirmed = admin.onPeerDivergence("ab".repeat(32), "replica-1");
        Check.equal(CensorIntegrity.State.PEER_DIVERGENCE, confirmed.getState(), "an hour later it is");
        Check.isTrue(confirmed.requiresRestriction(), "and members are restricted");

        TrustFixture u = new TrustFixture();
        u.b.admin().onPeerDivergence("cd".repeat(32), "replica-1");
        Check.isTrue(u.b.admin().onPeerDivergence("cd".repeat(32), "replica-2").requiresRestriction(),
                "a second replica confirms at once");

        TrustFixture w = new TrustFixture();
        w.b.admin().onPeerDivergence("ef".repeat(32), "replica-1");
        w.clock.advance(Duration.ofDays(8));
        Check.isFalse(w.b.admin().onPeerDivergence("ef".repeat(32), "replica-2").requiresRestriction(),
                "after a week unconfirmed, a new report starts again");
    }

    public static void testStrangersMayOpenSessionsOnlyOverTheHubsWifi() {
        TrustFixture t = new TrustFixture();
        t.setUp();
        HubSessionPolicy atB = new HubSessionPolicy(t.b.hubKey.fingerprint(), t.auditorB.getWeb());
        String stranger = org.shalim.crypto.SoftwareSigner.generate().fingerprint();
        Check.isTrue(atB.admits(stranger, Transport.Kind.WIFI), "a stranger on the hub's Wi-Fi: yes");
        Check.isFalse(atB.admits(stranger, Transport.Kind.BLUETOOTH_MESH), "over Bluetooth: no");
        Check.isFalse(atB.admits(stranger, Transport.Kind.CELLULAR), "over the internet: no");
        Check.isTrue(atB.admits(t.a.hubKey.fingerprint(), Transport.Kind.CELLULAR), "a linked hub: any way");
        Check.isTrue(atB.admits(t.b.hubKey.fingerprint(), Transport.Kind.BLUETOOTH_MESH), "its own replicas: any way");
    }
}
