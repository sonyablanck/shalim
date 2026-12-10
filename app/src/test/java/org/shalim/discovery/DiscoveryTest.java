package org.shalim.discovery;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.shalim.crypto.SoftwareSigner;
import org.shalim.ml.CensorEngine;
import org.shalim.ml.stub.FixedCensor;
import org.shalim.testing.Check;
import org.shalim.testing.OpenRingScheme;
import org.shalim.trust.TrustRoots;
import org.shalim.trust.VerificationProof;
import org.shalim.trust.VerifierRing;

/** Stage 5b: cards, trust roots, the verified set, search, gossip, skills and onboarding. */
public final class DiscoveryTest {

    private static final Instant T = Instant.parse("2026-12-11T10:00:00Z");

    private DiscoveryTest() {
    }

    private static FixedCensor censor() {
        FixedCensor c = new FixedCensor(Map.of("forbidden", new FixedCensor.Rule(CensorEngine.Decision.BLOCK,
                CensorEngine.Category.CHILD_SAFEGUARDING, 0.99f)));
        try {
            c.load();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return c;
    }

    /** A small network: hubs with keys, ring identities, cards and positions along the coast. */
    private static final class Net {
        final OpenRingScheme scheme = new OpenRingScheme();
        final FixedCensor censor = censor();
        final List<SoftwareSigner> founders = List.of(SoftwareSigner.generate(), SoftwareSigner.generate(),
                SoftwareSigner.generate());
        final Map<String, SoftwareSigner> keys = new HashMap<>();
        final Map<String, byte[]> ids = new HashMap<>();
        final Map<String, HubCard> cards = new HashMap<>();
        final List<String> order = new ArrayList<>();

        String hub(String name, double lat, List<Integer> skills) {
            SoftwareSigner k = SoftwareSigner.generate();
            byte[] id = scheme.newIdentity();
            HubCard card = HubCard.issue(k, new HubCard.Content(name, name + " community workshop", skills, lat, 0.57,
                    LocalDate.of(2026, 12, 1), true, org.shalim.crypto.EncryptionKeyPair.generate().publicKey(),
                    scheme.commitment(id)), censor, T);
            keys.put(k.fingerprint(), k);
            ids.put(k.fingerprint(), id);
            cards.put(k.fingerprint(), card);
            order.add(k.fingerprint());
            return k.fingerprint();
        }

        TrustRoots roots(String... fps) {
            return TrustRoots.sign(founders.subList(0, 2), 1, T, List.of(fps));
        }

        /** {@code signer} vouches for {@code subject} over a ring of the given members. */
        byte[] vouch(String signer, String subject, String... ring) {
            List<VerifierRing.Candidate> cs = new ArrayList<>();
            for (String fp : ring) {
                HubCard c = cards.get(fp);
                cs.add(new VerifierRing.Candidate(fp, c.getRingCommitment(), c.getLatitude(), c.getLongitude()));
            }
            HubCard s = cards.get(subject);
            VerifierRing r = VerifierRing.choose(subject, s.getLatitude(), s.getLongitude(), signer, cs);
            VerificationProof p = VerificationProof.sign(scheme, ids.get(signer), subject, r, T);
            return CardGossip.encodeProof(p);
        }

        HubDirectory directory(TrustRoots roots) {
            HubDirectory d = new HubDirectory(roots, scheme, censor);
            for (String fp : order) {
                Check.isTrue(d.accept(cards.get(fp).encode(), T), "card accepted");
            }
            return d;
        }
    }

    // --- cards ----------------------------------------------------------------

    public static void testACardFitsOneFrameAndCannotBeAltered() {
        FixedCensor censor = censor();
        SoftwareSigner k = SoftwareSigner.generate();
        String longest = "x".repeat(HubCard.MAX_DESCRIPTION_CHARS);
        HubCard card = HubCard.issue(k, new HubCard.Content("A".repeat(HubCard.MAX_NAME_CHARS), longest,
                List.of(1, 2, 3), 50.8563, 0.5732, LocalDate.of(2026, 12, 1), true, new byte[32], new byte[32]),
                censor, T);
        Check.notNull(card, "issued");
        byte[] bytes = card.encode();
        Check.isTrue(bytes.length <= HubCard.MAX_ENCODED_BYTES, "fits one card frame: " + bytes.length);
        HubCard back = HubCard.received(bytes, censor, T);
        Check.notNull(back, "received");
        Check.equal(50.86, back.getLatitude(), "the map point is rounded to about a kilometre");
        Check.equal(k.fingerprint(), back.getIssuerKeyFingerprint(), "and names its issuer");
        bytes[40] ^= 1;
        Check.isNull(HubCard.received(bytes, censor, T), "a flipped bit is refused");
        Check.isNull(HubCard.issue(k, new HubCard.Content("Forbidden things", "", List.of(), 50.0, 0.0,
                LocalDate.of(2026, 12, 1), false, null, null), censor, T), "the hub's censor refuses to issue it");
        Check.isNull(HubCard.issue(k, new HubCard.Content("Hub", longest + "y", List.of(), 50.0, 0.0,
                LocalDate.of(2026, 12, 1), false, null, null), censor, T), "151 characters is too long");
        Check.isNull(HubCard.issue(k, new HubCard.Content("Hub", "", List.of(99), 50.0, 0.0,
                LocalDate.of(2026, 12, 1), false, null, null), censor, T), "skills must be taxonomy terms");
    }

    public static void testEveryDeviceReScreensACard() {
        SoftwareSigner k = SoftwareSigner.generate();
        HubCard card = HubCard.issue(k, new HubCard.Content("Workshop", "forbidden goods here", List.of(),
                50.0, 0.0, LocalDate.of(2026, 12, 1), false, null, null), new FixedCensor(), T);
        Check.isNull(card, "an unloaded censor holds everything for review, so no card");
        FixedCensor permissive = new FixedCensor();
        try {
            permissive.load();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        HubCard slipped = HubCard.issue(k, new HubCard.Content("Workshop", "forbidden goods here", List.of(),
                50.0, 0.0, LocalDate.of(2026, 12, 1), false, null, null), permissive, T);
        Check.notNull(slipped, "a hub whose own censor lets it through can issue it");
        Check.isNull(HubCard.received(slipped.encode(), censor(), T), "but no other device will show it");
        Check.isNull(HubCard.received(slipped.encode(), censor(), T.minus(Duration.ofHours(1))),
                "nor one dated in the future");
    }

    // --- roots and the verified set ---------------------------------------------

    public static void testTheRootListNeedsTwoOfTheThreeFoundersAndNeverRollsBack() {
        List<SoftwareSigner> f = List.of(SoftwareSigner.generate(), SoftwareSigner.generate(),
                SoftwareSigner.generate());
        List<byte[]> pinned = f.stream().map(SoftwareSigner::publicKey).toList();
        TrustRoots draft = TrustRoots.draft(2, T, List.of("aa", "bb", "cc"));
        Check.isNull(TrustRoots.verify(draft.encode(), pinned, 2, 0), "unsigned: refused");
        TrustRoots one = draft.signedBy(f.get(0));
        Check.isNull(TrustRoots.verify(one.encode(), pinned, 2, 0), "one founder alone cannot change the list");
        Check.isNull(TrustRoots.verify(one.signedBy(f.get(0)).encode(), pinned, 2, 0),
                "nor by signing twice");
        SoftwareSigner outsider = SoftwareSigner.generate();
        Check.isNull(TrustRoots.verify(one.signedBy(outsider).encode(), pinned, 2, 0),
                "a signature from a key that is not pinned does not count");
        TrustRoots two = one.signedBy(f.get(2));
        Check.notNull(TrustRoots.verify(two.encode(), pinned, 2, 0), "any two founders can");
        Check.isNull(TrustRoots.verify(two.encode(), pinned, 3, 0), "a threshold of three would need all three");
        Check.isNull(TrustRoots.verify(two.encode(), pinned, 2, 3), "an older list is refused");
        HubDirectory d = new HubDirectory(two, new OpenRingScheme(), censor());
        Check.isFalse(d.updateRoots(TrustRoots.sign(f.subList(0, 2), 1, T, List.of("dd"))), "even once installed");
        Check.isTrue(d.updateRoots(TrustRoots.sign(f.subList(1, 3), 3, T, List.of("dd"))), "a newer one replaces it");
    }

    public static void testVerificationTracesBackToTheRoots() {
        Net n = new Net();
        String a = n.hub("Alpha", 50.85, List.of());
        String b = n.hub("Beta", 50.86, List.of());
        String c = n.hub("Gamma", 50.87, List.of());
        String x = n.hub("New hub", 50.88, List.of());
        String y = n.hub("Second wave", 50.89, List.of());
        String s1 = n.hub("Sock one", 50.90, List.of());
        String s2 = n.hub("Sock two", 50.91, List.of());
        String s3 = n.hub("Sock three", 50.92, List.of());
        String s4 = n.hub("Sock four", 50.93, List.of());
        HubDirectory d = n.directory(n.roots(a, b, c));
        d.accept(n.vouch(a, x, a, b, c), T);       // a root checks X
        d.accept(n.vouch(x, y, x, a, b), T);       // X, now verified, checks Y
        d.accept(n.vouch(s1, s2, s1, s2, s3, s4), T);  // socks vouching among themselves...
        d.accept(n.vouch(s2, s1, s1, s2, s3, s4), T);
        d.accept(n.vouch(s3, s1, s1, s2, s3, s4), T);
        d.accept(n.vouch(s1, s3, a, b, s1), T);    // ...and one hiding in a ring of roots
        var v = d.verified(T);
        Check.isTrue(v.isRoot(a) && v.isVerified(a), "roots are verified");
        Check.equal(1, v.count(x), "X is checked by one verified hub");
        Check.isTrue(v.isVerified(y), "Y traces back through X");
        Check.isFalse(v.isVerified(s1) || v.isVerified(s2) || v.isVerified(s3) || v.isVerified(s4),
                "socks vouching for each other never become verified, even with roots in the ring");
    }

    // --- search -----------------------------------------------------------------

    public static void testSearchShowsOnlyCheckedHubsAtTheChosenLevel() {
        Net n = new Net();
        String a = n.hub("Alpha", 50.85, List.of(1));
        String b = n.hub("Beta", 50.86, List.of(2));
        String c = n.hub("Gamma", 50.87, List.of(3));
        String once = n.hub("Bike kitchen", 50.88, List.of(5));
        String twice = n.hub("Seed library", 50.89, List.of(19));
        String never = n.hub("Unchecked hub", 50.84, List.of(5));
        String far = n.hub("Far hub", 53.0, List.of(5));
        HubDirectory d = n.directory(n.roots(a, b, c));
        d.accept(n.vouch(a, once, a, b, c), T);
        d.accept(n.vouch(a, twice, a, b, c), T);
        d.accept(n.vouch(b, twice, a, b, c), T);
        d.accept(n.vouch(a, far, a, b, c), T);
        d.accept(n.vouch(b, far, a, b, c), T);
        HubDirectory.Query q = HubDirectory.Query.near(50.86, 0.57);
        List<String> found = d.search(q, T).stream().map(r -> r.card().getName()).toList();
        Check.isTrue(found.containsAll(List.of("Alpha", "Beta", "Gamma", "Seed library")), "roots and the twice-checked");
        Check.isFalse(found.contains("Bike kitchen"), "the default level 2 hides a hub one hub checked");
        Check.isFalse(found.contains("Unchecked hub"), "an unchecked hub never appears");
        Check.isFalse(found.contains("Far hub"), "nor one outside the radius");
        List<HubDirectory.Result> weak = d.search(q.atLevel(1), T);
        HubDirectory.Result bike = weak.stream().filter(r -> r.card().getName().equals("Bike kitchen")).findFirst()
                .orElse(null);
        Check.notNull(bike, "level 1 shows it");
        Check.isTrue(bike.weak(), "labelled weak");
        Check.isFalse(d.search(q.atLevel(0), T).stream().anyMatch(r -> r.card().getName().equals("Unchecked hub")),
                "asking for level 0 gets level 1: there is no level 0");
        Check.isTrue(weak.stream().filter(r -> r.card().getName().equals("Alpha")).findFirst().orElseThrow()
                .foundingHub(), "founding hubs say so");
        Check.equal(List.of("Bike kitchen"), d.search(q.atLevel(1).withSkills(Set.of(5)), T).stream()
                .map(r -> r.card().getName()).toList(), "skill filter");
        Check.equal(List.of("Seed library"), d.search(q.withText("SEED"), T).stream()
                .map(r -> r.card().getName()).toList(), "word filter, ignoring case");
        Check.equal(never, d.byPosterCode(n.cards.get(never).posterCode()).getIssuerKeyFingerprint(),
                "the unchecked hub is still reachable by its poster code");
        Check.isTrue(d.search(q.atLevel(5), T).stream().allMatch(HubDirectory.Result::foundingHub),
                "level 5: nothing here is checked by five, so only founding hubs");
    }

    public static void testAProofThatArrivesBeforeItsRingStillCounts() {
        Net n = new Net();
        String a = n.hub("Alpha", 50.85, List.of());
        String b = n.hub("Beta", 50.86, List.of());
        String c = n.hub("Gamma", 50.87, List.of());
        String x = n.hub("New hub", 50.88, List.of());
        HubDirectory d = new HubDirectory(n.roots(a, b, c), n.scheme, n.censor);
        Check.isTrue(d.accept(n.vouch(a, x, a, b, c), T), "proof held");
        Check.isFalse(d.verified(T).isVerified(x), "nothing to check it against yet");
        for (String fp : List.of(a, b, c, x)) {
            d.accept(n.cards.get(fp).encode(), T);
        }
        Check.isTrue(d.verified(T).isVerified(x), "counted once the cards arrive");
        Check.isTrue(n.vouch(a, x, a, b, c).length <= HubCard.MAX_ENCODED_BYTES, "a proof fits one frame");
    }

    // --- skills -----------------------------------------------------------------

    public static void testTheCardShowsTheThreeBestAttestedSkills() {
        Check.equal(40, SkillTaxonomy.all().size(), "forty terms");
        Map<String, Integer> members = new HashMap<>();
        members.put("electronics", 1);
        members.put("cooking", 4);
        members.put("first aid", 3);
        members.put("seed saving", 2);
        List<Integer> ids = CardSkills.choose(List.of("bicycle repair", "bicycle repair", "bicycle repair",
                "cooking", "seed saving", "woodwork", "not a term"), members);
        Check.equal(List.of(SkillTaxonomy.byLabel("cooking").id(), SkillTaxonomy.byLabel("first aid").id(),
                SkillTaxonomy.byLabel("seed saving").id()), ids,
                "cooking on 5; then three tied on 3, more members first: first aid, seed saving, not bicycle repair");
        Check.isFalse(ids.contains(SkillTaxonomy.byLabel("electronics").id()),
                "one member's skill never reaches the card");
        Check.isTrue(CardSkills.choose(List.of("woodwork"), Map.of("woodwork", 1)).isEmpty(),
                "nor does a skill attested twice");
    }

    // --- onboarding ---------------------------------------------------------------

    public static void testOnboardingRequestsReachOnlyTheAdminsAndRepliesOnlyTheAsker() {
        FixedCensor censor = censor();
        SoftwareSigner hubKey = SoftwareSigner.generate();
        org.shalim.crypto.EncryptionKeyPair inboxKey = org.shalim.crypto.EncryptionKeyPair.generate();
        OnboardingInbox inbox = new OnboardingInbox(inboxKey, hubKey.fingerprint(), censor);
        HubCard card = HubCard.issue(hubKey, new HubCard.Content("Workshop", "", List.of(), 50.0, 0.0,
                LocalDate.of(2026, 12, 1), true, inbox.publicKey(), null), censor, T);
        OnboardingRequest.Outgoing mine = OnboardingRequest.compose(card, "I fix bikes and would like to join", T);
        OnboardingRequest.Outgoing other = OnboardingRequest.compose(card, "Me too", T);
        Check.isTrue(inbox.receive(mine.sealed(), T), "queued for the admins");
        Check.isFalse(inbox.receive(mine.sealed(), T), "once");
        Check.isFalse(inbox.receive(OnboardingRequest.compose(card, "forbidden trade", T).sealed(), T),
                "a request the censor would not allow never reaches an admin");
        OnboardingInbox wrongHub = new OnboardingInbox(org.shalim.crypto.EncryptionKeyPair.generate(),
                hubKey.fingerprint(), censor);
        Check.isFalse(wrongHub.receive(mine.sealed(), T), "only the card's key opens it");
        String id = inbox.pending(T).get(0).requestId();
        byte[] reply = inbox.accept(id, "Saturday 11:00, the café on the corner of the high street", T);
        Check.notNull(reply, "accepted");
        Check.equal("Saturday 11:00, the café on the corner of the high street",
                OnboardingRequest.read(mine, hubKey.fingerprint(), reply).placeAndTime(), "the asker can read it");
        Check.isNull(OnboardingRequest.read(other, hubKey.fingerprint(), reply), "nobody else can");
        Check.isTrue(inbox.pending(T).isEmpty(), "and it has left the queue");
        HubCard closed = HubCard.issue(hubKey, new HubCard.Content("Workshop", "", List.of(), 50.0, 0.0,
                LocalDate.of(2026, 12, 1), false, null, null), censor, T);
        Check.isNull(OnboardingRequest.compose(closed, "hello", T), "a hub not taking requests gets none");
        for (int i = 0; i < OnboardingInbox.MAX_PENDING + 5; i++) {
            inbox.receive(OnboardingRequest.compose(card, "hello " + i, T).sealed(), T);
        }
        Check.equal(OnboardingInbox.MAX_PENDING, inbox.pending(T).size(), "a flood stops at the cap");
        Check.equal(0, inbox.pending(T.plus(Duration.ofDays(15))).size(), "and requests expire");
    }
}
