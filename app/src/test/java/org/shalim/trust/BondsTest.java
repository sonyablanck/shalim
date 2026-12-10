package org.shalim.trust;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.shalim.crypto.SoftwareSigner;
import org.shalim.testing.Check;
import org.shalim.testing.OpenRingScheme;
import org.shalim.testing.TrustFixture;

/** Stage 5a: bond exchange, ring choice and bond proofs. */
public final class BondsTest {

    private static final Instant T = Instant.parse("2026-12-07T12:00:00Z");

    private BondsTest() {
    }

    // --- rings and proofs, without hubs --------------------------------------

    /** A small region: hubs along a line, about 1.1 km apart, plus a few far away. */
    private static final class Region {
        final OpenRingScheme scheme = new OpenRingScheme();
        final List<String> fps = new ArrayList<>();
        final Map<String, byte[]> identities = new HashMap<>();
        final List<VerifierRing.Candidate> candidates = new ArrayList<>();

        Region(int near, int far) {
            for (int i = 0; i < near + far; i++) {
                String fp = SoftwareSigner.generate().fingerprint();
                byte[] id = scheme.newIdentity();
                fps.add(fp);
                identities.put(fp, id);
                double lat = i < near ? 50.85 + i * 0.01 : 52.0 + i * 0.01; // far ones ~130 km north
                candidates.add(new VerifierRing.Candidate(fp, scheme.commitment(id), lat, 0.57));
            }
        }

        byte[] commitmentOf(String fp) {
            byte[] id = identities.get(fp);
            return id == null ? null : scheme.commitment(id);
        }

        VerificationProof vouch(String signer, String subject, Instant now) {
            VerifierRing.Candidate s = candidates.stream().filter(c -> c.keyFingerprint().equals(subject)).findFirst()
                    .orElseThrow();
            VerifierRing ring = VerifierRing.choose(subject, s.latitude(), s.longitude(), signer, candidates);
            return VerificationProof.sign(scheme, identities.get(signer), subject, ring, now);
        }
    }

    public static void testDistinctPeersAreCountedOnceEachAndNeverPooledAcrossEpochs() {
        Region r = new Region(8, 0);
        String subject = r.fps.get(0);
        List<VerificationProof> proofs = new ArrayList<>();
        for (int i = 1; i <= 3; i++) {
            proofs.add(r.vouch(r.fps.get(i), subject, T));
        }
        proofs.add(r.vouch(r.fps.get(1), subject, T.plusSeconds(60)));
        Check.equal(3, VerificationProof.count(proofs, subject, r.scheme, r::commitmentOf, T.plusSeconds(120)),
                "three peers, one of them twice: three");
        // Next epoch, the first peer re-signs; inside the grace day both epochs are valid.
        Instant next = VerificationProof.epochStart(VerificationProof.epochOf(T) + 1).plusSeconds(60);
        proofs.add(r.vouch(r.fps.get(1), subject, next));
        Check.equal(3, VerificationProof.count(proofs, subject, r.scheme, r::commitmentOf, next),
                "a new epoch's tag is not a fourth peer: counts are per epoch, never summed");
        Check.equal(1, VerificationProof.count(proofs, subject, r.scheme, r::commitmentOf,
                VerificationProof.expiryOf(VerificationProof.epochOf(T)).plusSeconds(1)), "the old epoch's proofs lapse");
    }

    public static void testAHubCannotVouchForItselfOrForgeARing() {
        Region r = new Region(8, 0);
        String subject = r.fps.get(0);
        Check.isNull(VerifierRing.choose(subject, 50.85, 0.57, subject, r.candidates), "no ring with the subject signing");
        VerificationProof p = r.vouch(r.fps.get(1), subject, T);
        Check.isFalse(p.getRingMembers().contains(subject), "the subject is never in its own ring");
        // A device missing one member's card cannot check the ring, so does not count the proof.
        String missing = p.getRingMembers().get(2);
        Check.equal(0, VerificationProof.count(List.of(p), subject, r.scheme, fp -> fp.equals(missing) ? null
                : r.commitmentOf(fp), T), "an unknown ring member means not counted here");
        // A ring padded with invented commitments fails against real cards.
        List<VerifierRing.Candidate> fake = new ArrayList<>(r.candidates.subList(0, 2));
        OpenRingScheme s = r.scheme;
        byte[] selfId = s.newIdentity();
        String sock = SoftwareSigner.generate().fingerprint();
        fake.add(new VerifierRing.Candidate(sock, s.commitment(selfId), 50.86, 0.57));
        for (int i = 0; i < 3; i++) {
            fake.add(new VerifierRing.Candidate(SoftwareSigner.generate().fingerprint(), s.commitment(s.newIdentity()),
                    50.86, 0.57));
        }
        VerificationProof forged = VerificationProof.sign(s, selfId, subject, VerifierRing.choose(subject, 50.85, 0.57, sock, fake), T);
        Check.notNull(forged, "the forger can sign over its own invented ring");
        Check.equal(0, VerificationProof.count(List.of(forged), subject, s, r::commitmentOf, T),
                "but no searcher holds cards for invented hubs, so it never counts");
    }

    public static void testSmallRegionsArePaddedAndTooFewHubsMeansNoProof() {
        Region tiny = new Region(3, 0);
        Check.isNull(VerifierRing.choose(tiny.fps.get(0), 50.85, 0.57, tiny.fps.get(1), tiny.candidates),
                "two possible signers is no anonymity: no proof at all");
        Region sparse = new Region(3, 4);
        VerifierRing ring = VerifierRing.choose(sparse.fps.get(0), 50.85, 0.57, sparse.fps.get(1), sparse.candidates);
        Check.notNull(ring, "padded with more distant listed hubs");
        Check.equal(VerifierRing.MIN_SIZE, ring.size(), "up to the minimum");
    }

    public static void testADistantSignerGetsAWholeTierNotAnOutlierRing() {
        Region r = new Region(6, 4);
        String subject = r.fps.get(0);
        String farSigner = r.fps.get(8);
        VerifierRing ring = VerifierRing.choose(subject, 50.85, 0.57, farSigner, r.candidates);
        Check.notNull(ring, "a checker 130 km away still vouches");
        Check.equal(9, ring.size(), "the whole 160-mile tier: every other hub, near and far");
        VerifierRing nearRing = VerifierRing.choose(subject, 50.85, 0.57, r.fps.get(3), r.candidates);
        Check.equal(5, nearRing.size(), "a near checker gets the 20-mile tier, whoever signs from it");
        Check.equal(nearRing.getMembers(), VerifierRing.choose(subject, 50.85, 0.57, r.fps.get(2), r.candidates)
                .getMembers(), "and the same ring for every checker in that tier");
        Region dense = new Region(20, 0);
        Check.isNull(VerifierRing.choose(dense.fps.get(0), 50.85, 0.57, dense.fps.get(19), dense.candidates),
                "beyond the nearest twelve, a checker cannot vouch anonymously");
    }

    // --- bond exchange between two hubs -------------------------------------

    private static TrustFixture mutual() {
        TrustFixture t = new TrustFixture();
        t.enableReverse();
        Check.notNull(t.setUp(), "A checks B");
        Check.notNull(t.setUpReverse(), "B checks A");
        for (int i = 0; i < 12 && !(t.link().counts(t.now()) && t.reverseLink().counts(t.now())); i++) {
            t.dayBoth(70);
        }
        Check.isTrue(t.link().counts(t.now()) && t.reverseLink().counts(t.now()), "both directions count");
        return t;
    }

    /** A directory where A, B and four neighbours are all verified: enough for a ring. */
    private static Vouching.VerifierDirectory directory(TrustFixture t, OpenRingScheme scheme, byte[] aId,
                                                        byte[] bId) {
        List<VerifierRing.Candidate> all = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            all.add(new VerifierRing.Candidate(SoftwareSigner.generate().fingerprint(),
                    scheme.commitment(scheme.newIdentity()), 50.85 + i * 0.01, 0.56));
        }
        all.add(new VerifierRing.Candidate(t.a.hubKey.fingerprint(), scheme.commitment(aId), 50.855, 0.573));
        all.add(new VerifierRing.Candidate(t.b.hubKey.fingerprint(), scheme.commitment(bId), 50.86, 0.58));
        return new Vouching.VerifierDirectory() {
            @Override
            public List<VerifierRing.Candidate> verifiedCandidates(Instant now) {
                return all;
            }

            @Override
            public VerifierRing.Candidate locate(String fp, Instant now) {
                return all.stream().filter(c -> c.keyFingerprint().equals(fp)).findFirst().orElse(null);
            }
        };
    }

    public static void testTheCheckingHubVouchesAndWithdrawalStopsIt() {
        TrustFixture t = mutual();
        OpenRingScheme scheme = new OpenRingScheme();
        byte[] aId = scheme.newIdentity();
        byte[] bId = scheme.newIdentity();
        Vouching.VerifierDirectory dir = directory(t, scheme, aId, bId);
        t.auditorA.withVouching(scheme, aId, dir);
        t.auditorB.withVouching(scheme, bId, dir);
        t.dayBoth(20);
        List<VerificationProof> onB = t.auditorB.getVouching().publishableProofs(t.now());
        Check.equal(1, onB.size(), "A checks B, so B's card carries A's proof");
        Check.equal(1, VerificationProof.count(onB, t.b.hubKey.fingerprint(), scheme,
                fp -> dir.commitmentOf(fp, t.now()), t.now()), "which counts as one checker");
        Check.isFalse(onB.get(0).getRingMembers().contains(t.b.hubKey.fingerprint()), "it does not name B");
        Check.isTrue(onB.get(0).getRingMembers().contains(t.a.hubKey.fingerprint())
                && onB.get(0).getRingMembers().size() >= VerifierRing.MIN_SIZE, "A is hidden among at least three");
        Check.equal(1, t.auditorA.getVouching().publishableProofs(t.now()).size(), "and B checks A back");
        Check.equal(1, t.auditorA.getWeb().currentBondCount(t.now()), "bonds still form between them");
        // A's admin withdraws by hand. A non-admin cannot.
        Check.isFalse(t.auditorA.withdraw(t.b.admin.fingerprint(), t.b.hubKey.fingerprint(), t.now()),
                "only A's own admins can withdraw A's check");
        Check.isTrue(t.auditorA.withdraw(t.a.admin.fingerprint(), t.b.hubKey.fingerprint(), t.now()),
                "A's admin withdraws");
        Check.isNull(t.auditorA.getVouching().vouchFor(t.b.hubKey.fingerprint(), t.now()), "A no longer vouches");
        Check.equal(0, t.auditorA.getWeb().currentBondCount(t.now()), "and the bond goes with it");
        Instant later = VerificationProof.expiryOf(VerificationProof.epochOf(t.now())).plusSeconds(1);
        Check.equal(0, t.auditorB.getVouching().publishableProofs(later).size(),
                "within an epoch and a day, B's card shows one fewer");
    }

    public static void testWithoutARingSchemeNothingIsVouched() {
        TrustFixture t = mutual();
        t.dayBoth(20);
        Check.equal(1, t.auditorA.getWeb().currentBondCount(t.now()), "bonds are plain signatures and still form");
        Check.equal(0, t.auditorB.getVouching().publishableProofs(t.now()).size(), "but no proof is made");
    }

    public static void testADroppedCountMakesOtherCheckersLookAgain() {
        TrustFixture t = new TrustFixture();
        t.setUp();
        for (int i = 0; i < 10 && t.link().getState() != AuthLink.State.ACTIVE; i++) {
            t.day(70);
        }
        String b = t.b.hubKey.fingerprint();
        Check.isFalse(t.auditorA.noteVerificationCount(b, 3), "first sighting: nothing to compare");
        Check.isFalse(t.auditorA.noteVerificationCount(b, 3), "unchanged");
        Check.isTrue(t.auditorA.noteVerificationCount(b, 2), "one checker gone: look again");
        Check.equal(t.now(), t.auditorA.scheduleSynthetic(t.link(), 50, t.now(), new java.util.Random(1),
                null), "the next synthetic probe is due now");
        Check.isFalse(t.auditorA.isReEvaluating(b), "once");
    }

    public static void testAForgedProposalIsRefused() {
        TrustFixture t = mutual();
        SoftwareSigner impostor = SoftwareSigner.generate();
        AuthBond forged = AuthBond.received(null, t.a.hubKey.fingerprint().compareTo(t.b.hubKey.fingerprint()) < 0
                        ? t.a.hubKey.fingerprint() : t.b.hubKey.fingerprint(),
                t.a.hubKey.fingerprint().compareTo(t.b.hubKey.fingerprint()) < 0
                        ? t.b.hubKey.fingerprint() : t.a.hubKey.fingerprint(),
                t.now(), t.now().plus(AuthBond.TTL), null, null);
        forged.signAs(impostor);
        Check.isNull(t.auditorB.getResponder().cosignBond(forged, t.now()), "not signed by A: refused");
        AuthBond tooLong = AuthBond.propose(t.a.hubKey, t.link(),
                t.auditorA.getWeb().inboundFrom(t.b.hubKey.fingerprint()), t.now());
        AuthBond stretched = AuthBond.received(tooLong.getBondId(), tooLong.getKeyFingerprintA(),
                tooLong.getKeyFingerprintB(), t.now(), t.now().plus(Duration.ofDays(30)), null, null);
        stretched.signAs(t.a.hubKey);
        Check.isNull(t.auditorB.getResponder().cosignBond(stretched, t.now()), "a month-long bond: refused");
    }

    // --- admin overlap, re-run daily ----------------------------------------

    public static void testASharedAdminEndsTheLinkTheNextDay() {
        TrustFixture t = new TrustFixture();
        t.setUp();
        for (int i = 0; i < 10 && t.link().getState() != AuthLink.State.ACTIVE; i++) {
            t.day(70);
        }
        Check.equal(AuthLink.State.ACTIVE, t.link().getState(), "active");
        // B's admin becomes an admin of A: the hubs now share an admin.
        t.a.admin().admit(t.a.admin.fingerprint(), t.b.admin.fingerprint(),
                org.shalim.identity.Role.MEMBER, null, null, null, false);
        Check.isTrue(t.a.admin().assignRole(t.a.admin.fingerprint(), t.b.admin.fingerprint(),
                org.shalim.identity.Role.ADMIN), "promoted");
        t.day(70);
        Check.equal(AuthLink.State.INELIGIBLE, t.link().getState(), "caught by the daily re-run, the same day");
        Check.equal(ProberEligibility.Result.SHARED_ADMIN, t.link().getEligibility(), "for that reason");
    }

    public static void testNoPresentationWithoutAFreshOverlapCheck() {
        TrustFixture t = new TrustFixture();
        t.setUp();
        t.refreshCredential();
        EligibilityProof proof = t.wallet.present(t.b.hubKey.fingerprint(), t.a.hubKey.fingerprint(), t.today(),
                t.auditorB.getSchedule().getMinProberMembershipDays(), t.auditorB.getResponder().newChallenge());
        Check.equal(ProberEligibility.Result.NO_VALID_CREDENTIAL,
                t.auditorB.getResponder().presentDaily(t.a.hubKey.fingerprint(), proof, t.now()),
                "skipping the overlap check is refused, not waved through");
        t.overlapCheck();
        t.clock.advance(Duration.ofHours(2));
        Check.equal(ProberEligibility.Result.NO_VALID_CREDENTIAL,
                t.auditorB.getResponder().presentDaily(t.a.hubKey.fingerprint(), proof, t.now()),
                "nor is a check from hours ago");
    }
}
