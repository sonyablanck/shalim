package org.shalim.trust;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.EncryptionKeyPair;
import org.shalim.hub.HubPolicy;
import org.shalim.ml.stub.SeedProber;
import org.shalim.store.EncryptedStore;
import org.shalim.testing.Check;
import org.shalim.testing.TrustFixture;
import org.shalim.transport.InMemoryNetwork;
import org.shalim.transport.PeerEndpoint;
import org.shalim.transport.SyncService;
import org.shalim.transport.TransportProfile;

/** Stage 5a: trust state persistence, calls over sync, clock tolerances, the PSI-CA group. */
public final class TrustStateTest {

    private TrustStateTest() {
    }

    private static TrustFixture activeLink() {
        TrustFixture t = new TrustFixture();
        t.setUp();
        for (int i = 0; i < 10 && t.link().getState() != AuthLink.State.ACTIVE; i++) {
            t.day(70);
        }
        Check.equal(AuthLink.State.ACTIVE, t.link().getState(), "active");
        return t;
    }

    private static PeerAuditor rebuiltA(TrustFixture t, TrustSnapshot.Keys keys) {
        return new PeerAuditor(t.a.runtime, t.corpus, t.auditorA.getSchedule(), new SeedProber(t.corpus),
                keys.encryptionKeys(), new MemberCredentialIssuer(t.a.hubKey.fingerprint(), t.scheme,
                        (u, chain, ch) -> true));
    }

    // --- persistence --------------------------------------------------------

    public static void testLinksAndEvidenceSurviveARestart() throws Exception {
        TrustFixture t = activeLink();
        Path dir = Files.createTempDirectory("shalim-trust");
        byte[] kek = Bytes.random(32);
        EncryptedStore store = EncryptedStore.open(dir, kek);
        AuthLink before = t.link();
        int runs = t.auditorA.getWeb().getRuns().size();
        int ledger = t.auditorA.getLedger().getEntries().size();
        TrustSnapshot.save(store, t.auditorA);

        EncryptedStore reopened = EncryptedStore.open(dir, kek);
        TrustSnapshot.Keys keys = TrustSnapshot.loadKeys(reopened, t.a.hub.getHubId());
        Check.notNull(keys, "keys come back first");
        PeerAuditor restarted = rebuiltA(t, keys);
        Check.isTrue(TrustSnapshot.loadInto(reopened, restarted), "and then the state");
        AuthLink after = restarted.getWeb().outboundTo(t.b.hubKey.fingerprint());
        Check.notNull(after, "the link is still there");
        Check.equal(before.getState(), after.getState(), "in the same state");
        Check.equal(before.getLinkPseudonym(), after.getLinkPseudonym(), "under the same pseudonym");
        Check.isTrue(Bytes.equal(before.getNonceCommitment(), after.getNonceCommitment()), "with the same nonce chain");
        Check.equal(runs, restarted.getWeb().getRuns().size(), "the evidence window is intact");
        Check.equal(ledger, restarted.getLedger().getEntries().size(), "and so is the ledger");
        // The restarted auditor carries on: its next replay opens with the stored chain.
        t.screenAtB("lathe lesson x", org.shalim.ml.CensorEngine.Surface.HUB_QUERY);
        t.clock.advance(Duration.ofDays(1));
        t.refreshCredential();
        Map<String, LinkPeer> peers = new HashMap<>();
        peers.put(t.b.hubKey.fingerprint(), t.auditorB.getResponder());
        List<AuditRun> next = restarted.runDaily(t.today(), t.now(), peers, u -> t.wallet);
        Check.isTrue(next.stream().anyMatch(r -> r.getKind() == AuditRun.Kind.REPLAY
                && r.verdict() != AuditRun.Verdict.FAILED), "replay continues after the restart");
        Check.equal(AuthLink.State.ACTIVE, restarted.getWeb().outboundTo(t.b.hubKey.fingerprint()).getState(),
                "and the link stays active");
    }

    public static void testAnotherHubsTrustStateIsRefused() {
        TrustFixture t = activeLink();
        byte[] bytes = TrustSnapshot.encode(t.auditorA);
        Check.throwsA(TrustSnapshot.CorruptTrustStateException.class, () -> TrustSnapshot.restore(bytes, t.auditorB),
                "A's state cannot be loaded into B");
        byte[] cut = java.util.Arrays.copyOf(bytes, bytes.length / 2);
        PeerAuditor fresh = rebuiltA(t, TrustSnapshot.keysOf(bytes));
        Check.throwsA(TrustSnapshot.CorruptTrustStateException.class, () -> TrustSnapshot.restore(cut, fresh),
                "a truncated snapshot is refused whole");
        PeerAuditor wrongKey = new PeerAuditor(t.a.runtime, t.corpus, null, new SeedProber(t.corpus),
                EncryptionKeyPair.generate(), new MemberCredentialIssuer(t.a.hubKey.fingerprint(), t.scheme,
                        (u, chain, ch) -> true));
        Check.throwsA(TrustSnapshot.CorruptTrustStateException.class, () -> TrustSnapshot.restore(bytes, wrongKey),
                "an auditor built with a different replay key cannot take the state");
    }

    // --- calls over sync ----------------------------------------------------

    public static void testAuditTravelsOverAnAuthenticatedSession() {
        TrustFixture t = new TrustFixture();
        InMemoryNetwork net = new InMemoryNetwork(Clock.systemUTC());
        InMemoryNetwork.InMemoryTransport ta = net.join("A", TransportProfile.wifi(false));
        InMemoryNetwork.InMemoryTransport tb = net.join("B", TransportProfile.wifi(false));
        String aFp = t.a.hubKey.fingerprint();
        String bFp = t.b.hubKey.fingerprint();
        SyncService syncA = new SyncService("hub-a", List.of(ta), t.a.hubKey, null, Clock.systemUTC())
                .authorising(fp -> fp.equals(bFp)).withTimeout(Duration.ofSeconds(5)).attach();
        LinkPeerWire.Server server = new LinkPeerWire.Server(t.auditorB.getResponder(), t::now);
        SyncService syncB = new SyncService("hub-b", List.of(tb), t.b.hubKey, null, Clock.systemUTC())
                .authorising(fp -> fp.equals(aFp)).answeringPeerCalls(server::handle)
                .withTimeout(Duration.ofSeconds(5)).attach();
        try {
            PeerEndpoint toB = ta.discoverPeers().get(0);
            LinkPeer remoteB = new LinkPeerWire.Remote(bFp, t.b.hubKey.publicKey(), req -> syncA.call(toB, req));
            AuthLink link = t.auditorA.setUpAuthentication(remoteB, t.a.admin.fingerprint(), t.wallet, true, t.now());
            Check.notNull(link, "set up over the session");
            Check.isTrue(t.auditorB.getResponder().approve(aFp, t.b.admin.fingerprint(), t.now()), "approved at B");
            Map<String, LinkPeer> peers = new HashMap<>();
            peers.put(bFp, remoteB);
            for (int i = 0; i < 10 && t.link().getState() != AuthLink.State.ACTIVE; i++) {
                for (int j = 0; j < 70; j++) {
                    t.screenAtB((j % 2 == 0 ? "lathe lesson " : "seed swap ") + i + "-" + j,
                            org.shalim.ml.CensorEngine.Surface.HUB_QUERY);
                }
                t.clock.advance(Duration.ofDays(1));
                t.refreshCredential();
                t.auditorA.runDaily(t.today(), t.now(), peers, u -> t.wallet);
            }
            Check.equal(AuthLink.State.ACTIVE, t.link().getState(), "replay over the wire made the link active");
            Check.isTrue(t.auditorB.getWeb().inboundFrom(aFp).countsInbound(t.now()),
                    "and B heard its statement the same way");
            // A call in another hub's name gets no answer, even on a good session.
            LinkPeer liar = new LinkPeerWire.Remote(bFp, t.b.hubKey.publicKey(), req -> syncA.call(toB, req));
            byte[] nonce = t.auditorA.getReplay().revealNonce(t.link(), t.today().minusDays(1));
            Check.isNull(liar.open("someone-else", t.today().minusDays(1), nonce, 4, t.now()),
                    "openings only for the session's own key");
            Check.isTrue(syncB.sessionKeyOf(tb.discoverPeers().get(0)) != null, "B saw who it was talking to");
        } finally {
            ta.close();
            tb.close();
        }
    }

    // --- question 23 and the PSI-CA group ------------------------------------

    public static void testReplayDaysOutsideTheWindowOpenNothing() {
        LocalDate today = LocalDate.of(2026, 12, 7);
        Check.isTrue(ClockTolerance.replayDayAcceptable(today.minusDays(1), today), "yesterday");
        Check.isTrue(ClockTolerance.replayDayAcceptable(today, today), "today, a day's skew ahead");
        Check.isTrue(ClockTolerance.replayDayAcceptable(today.minusDays(8), today), "a weekly batch, a day late");
        Check.isFalse(ClockTolerance.replayDayAcceptable(today.minusDays(9), today), "but no further back");
        Check.isFalse(ClockTolerance.replayDayAcceptable(today.plusDays(1), today), "nor into the future");
        TrustFixture t = activeLink();
        LocalDate old = t.today().minusDays(9);
        byte[] nonce = t.auditorA.getReplay().revealNonce(t.link(), old);
        Check.isNull(t.auditorB.getResponder().open(t.a.hubKey.fingerprint(), old, nonce, 4, t.now()),
                "a committed nonce for an old day still opens nothing");
        Check.equal(Duration.ofMinutes(10), org.shalim.attestation.Attestation.MAX_CLOCK_SKEW,
                "signed timestamps: ±10 minutes");
    }

    public static void testPsiRunsInTheRfc3526ThreeThousandBitGroup() {
        BigInteger p = AdminOverlapCheck.P;
        Check.equal(3072, p.bitLength(), "3072 bits");
        Check.isTrue(p.isProbablePrime(64) && AdminOverlapCheck.Q.isProbablePrime(64), "a safe prime");
        // RFC 3526: p = 2^3072 - 2^3008 - 1 + 2^64 * ([2^2942 pi] + 1690314). Check the fixed bits and the offset's tail.
        Check.isTrue(p.toString(16).toUpperCase().startsWith("FFFFFFFFFFFFFFFFC90FDAA22168C234")
                && p.toString(16).toUpperCase().endsWith("A93AD2CAFFFFFFFFFFFFFFFF"), "group 15's value");
        TrustFixture t = new TrustFixture(true, null, 9, HubPolicy.Posture.COMMUNITY, null);
        Check.notNull(t.setUp(), "and link setup still works in it");
    }
}
