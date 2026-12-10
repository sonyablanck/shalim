package org.shalim.discovery;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.shalim.ml.CensorEngine;
import org.shalim.trust.RingSignatureScheme;
import org.shalim.trust.TrustRoots;
import org.shalim.trust.VerificationProof;
import org.shalim.trust.VerifiedSet;
import org.shalim.trust.VerifierRing;
import org.shalim.trust.Vouching;

/**
 * The cards this device holds, and hub search over them. Everything runs on
 * the device; no hub is ever asked anything, and a hub filtered out is shown
 * nothing and told nothing.
 *
 * <h2>Search levels (decided 10 December 2026)</h2>
 * <ul>
 *   <li>The searcher picks a trust level from 1 to 5, where 5 means five or
 *       more. Default {@link #DEFAULT_LEVEL} (2).</li>
 *   <li>A hub appears at level <i>n</i> if at least <i>n</i> verified hubs
 *       check it, as this device counts them ({@link VerifiedSet}).</li>
 *   <li>Level 1 is allowed but labelled weak: one hub's word.</li>
 *   <li>Trust roots, the founding hubs, appear at every level, as such.</li>
 *   <li>There is no level 0. A hub nobody verified has checked — new, never
 *       checked, or every checker gone — never appears in search, so a group
 *       no other hub will vouch for cannot use Shalim to be found. It can
 *       still be reached by its poster code ({@link #byPosterCode}).</li>
 *   <li>A hub with no map point (unlisted) never appears in search.</li>
 * </ul>
 *
 * <h2>Holding cards</h2>
 * <p>Newest card per hub; at most {@link #MAX_CARDS}, nearest kept first
 * when a home point is set. Proofs are held as received and decoded when
 * counted, so a proof that arrives before the cards of its ring is not lost.
 * Cards are pruned after {@link #RETENTION}.
 */
public final class HubDirectory implements Vouching.VerifierDirectory {

    public static final int DEFAULT_LEVEL = 2;
    public static final int MIN_LEVEL = 1;
    public static final int MAX_LEVEL = 5;
    public static final int MAX_CARDS = 5_000;
    public static final int MAX_PROOFS_PER_HUB = 32;
    public static final Duration RETENTION = Duration.ofDays(14);
    /** Default radius: 20 miles. Clamped to 160. */
    public static final double DEFAULT_RADIUS_METRES = 32_187;
    public static final double MAX_RADIUS_METRES = 257_495;

    private final RingSignatureScheme scheme;
    private final CensorEngine censor;
    private TrustRoots roots;
    private final Map<String, HubCard> cards = new LinkedHashMap<>();
    private final Map<String, List<byte[]>> rawProofs = new HashMap<>(); // subject fp -> items
    private VerifiedSet cached;
    private Instant cachedAt;

    /**
     * @param roots  the verified root list from this release; may be replaced by a newer one
     * @param scheme the ring scheme; null means no proof is ever counted (fail closed)
     * @param censor this device's own TinyCensor, which re-screens every card
     */
    public HubDirectory(TrustRoots roots, RingSignatureScheme scheme, CensorEngine censor) {
        this.roots = roots;
        this.scheme = scheme;
        this.censor = censor;
    }

    /** Installs a newer root list. An older or equal version is ignored. */
    public synchronized boolean updateRoots(TrustRoots newer) {
        if (newer == null || (roots != null && newer.getVersion() <= roots.getVersion())) {
            return false;
        }
        roots = newer;
        cached = null;
        return true;
    }

    // --- receiving gossip ----------------------------------------------------

    /** Takes one gossiped item: a core card or a proof. True if kept. */
    public synchronized boolean accept(byte[] item, Instant now) {
        return switch (CardGossip.kindOf(item)) {
            case CardGossip.KIND_CORE -> acceptCard(HubCard.received(item, censor, now), now);
            case CardGossip.KIND_PROOF -> acceptProofItem(item);
            default -> false;
        };
    }

    private boolean acceptCard(HubCard card, Instant now) {
        if (card == null || card.getIssuedAt().plus(RETENTION).isBefore(now)) {
            return false;
        }
        HubCard held = cards.get(card.getIssuerKeyFingerprint());
        if (held != null && !card.getIssuedAt().isAfter(held.getIssuedAt())) {
            return false;
        }
        cards.put(card.getIssuerKeyFingerprint(), card);
        if (cards.size() > MAX_CARDS) {
            String oldest = cards.values().stream().min(Comparator.comparing(HubCard::getIssuedAt))
                    .map(HubCard::getIssuerKeyFingerprint).orElse(null);
            cards.remove(oldest);
            rawProofs.remove(oldest);
        }
        cached = null;
        return true;
    }

    private boolean acceptProofItem(byte[] item) {
        if (item.length < 33 || item.length > HubCard.MAX_ENCODED_BYTES) {
            return false;
        }
        String subject = org.shalim.crypto.Bytes.hex(java.util.Arrays.copyOfRange(item, 1, 33));
        List<byte[]> list = rawProofs.computeIfAbsent(subject, k -> new ArrayList<>());
        for (byte[] held : list) {
            if (java.util.Arrays.equals(held, item)) {
                return false;
            }
        }
        if (list.size() >= MAX_PROOFS_PER_HUB) {
            list.remove(0); // oldest first; expired ones are dropped on prune anyway
        }
        list.add(item.clone());
        cached = null;
        return true;
    }

    /** Drops cards past retention, and proofs no longer current or about no held card. */
    public synchronized void prune(Instant now) {
        cards.values().removeIf(c -> c.getIssuedAt().plus(RETENTION).isBefore(now));
        rawProofs.keySet().retainAll(cards.keySet());
        for (List<byte[]> list : rawProofs.values()) {
            list.removeIf(item -> {
                VerificationProof p = CardGossip.decodeProof(item, this::expand);
                return p != null && !p.isCurrent(now);
            });
        }
        cached = null;
    }

    private String expand(String prefixHex) {
        String found = null;
        for (String fp : cards.keySet()) {
            if (fp.startsWith(prefixHex)) {
                if (found != null) {
                    return null; // ambiguous: not counted here
                }
                found = fp;
            }
        }
        return found;
    }

    // --- verification ---------------------------------------------------------

    /** The verified set over the cards held now. Recomputed when cards, proofs or the hour change. */
    public synchronized VerifiedSet verified(Instant now) {
        if (cached != null && cachedAt != null && !now.isBefore(cachedAt)
                && now.isBefore(cachedAt.plus(Duration.ofHours(1)))) {
            return cached;
        }
        List<VerifiedSet.Hub> hubs = new ArrayList<>();
        for (HubCard c : cards.values()) {
            List<VerificationProof> proofs = new ArrayList<>();
            for (byte[] item : rawProofs.getOrDefault(c.getIssuerKeyFingerprint(), List.of())) {
                VerificationProof p = CardGossip.decodeProof(item, this::expand);
                if (p != null) {
                    proofs.add(p);
                }
            }
            hubs.add(new VerifiedSet.Hub(c.getIssuerKeyFingerprint(), c.getRingCommitment(),
                    c.getLatitude() == null ? 0 : c.getLatitude(), c.getLongitude() == null ? 0 : c.getLongitude(),
                    proofs));
        }
        cached = VerifiedSet.compute(hubs, roots, scheme, now);
        cachedAt = now;
        return cached;
    }

    @Override
    public synchronized List<VerifierRing.Candidate> verifiedCandidates(Instant now) {
        return verified(now).candidates().stream()
                .filter(c -> cards.get(c.keyFingerprint()) != null && cards.get(c.keyFingerprint()).isListed())
                .toList();
    }

    @Override
    public synchronized VerifierRing.Candidate locate(String keyFingerprint, Instant now) {
        HubCard c = cards.get(keyFingerprint);
        if (c == null || !c.isListed()) {
            return null;
        }
        return new VerifierRing.Candidate(keyFingerprint, c.getRingCommitment() == null ? new byte[32]
                : c.getRingCommitment(), c.getLatitude(), c.getLongitude());
    }

    // --- search -------------------------------------------------------------

    /**
     * A search. {@code level} is clamped to 1..5; {@code skillIds} empty means
     * any; {@code text} matches words in the name and description, all of
     * them, ignoring case; null or blank means any.
     */
    public record Query(double latitude, double longitude, double radiusMetres, int level, Set<Integer> skillIds,
                        String text) {
        public static Query near(double latitude, double longitude) {
            return new Query(latitude, longitude, DEFAULT_RADIUS_METRES, DEFAULT_LEVEL, Set.of(), null);
        }

        public Query atLevel(int newLevel) {
            return new Query(latitude, longitude, radiusMetres, newLevel, skillIds, text);
        }

        public Query withSkills(Set<Integer> ids) {
            return new Query(latitude, longitude, radiusMetres, level, ids, text);
        }

        public Query withText(String words) {
            return new Query(latitude, longitude, radiusMetres, level, skillIds, words);
        }

        public Query within(double metres) {
            return new Query(latitude, longitude, metres, level, skillIds, text);
        }
    }

    /** One hub in the results, with what the searcher should be told about it. */
    public record Result(HubCard card, double distanceMetres, int verifiedBy, boolean foundingHub, boolean weak,
                         boolean possiblyOutOfDate) {
    }

    public synchronized List<Result> search(Query q, Instant now) {
        int level = Math.max(MIN_LEVEL, Math.min(MAX_LEVEL, q.level()));
        double radius = Math.max(0, Math.min(MAX_RADIUS_METRES, q.radiusMetres()));
        VerifiedSet v = verified(now);
        List<String> words = words(q.text());
        List<Result> out = new ArrayList<>();
        for (HubCard c : cards.values()) {
            if (!c.isListed()) {
                continue;
            }
            double d = c.distanceMetres(q.latitude(), q.longitude());
            if (d > radius) {
                continue;
            }
            String fp = c.getIssuerKeyFingerprint();
            boolean root = v.isRoot(fp);
            int n = v.count(fp);
            if (!root && n < level) {
                continue;
            }
            if (q.skillIds() != null && !q.skillIds().isEmpty()
                    && c.getSkillIds().stream().noneMatch(q.skillIds()::contains)) {
                continue;
            }
            if (!words.isEmpty()) {
                Set<String> have = new HashSet<>(words(c.getName() + " " + c.getDescription()));
                if (!have.containsAll(words)) {
                    continue;
                }
            }
            out.add(new Result(c, d, n, root, !root && n == 1, c.isStale(now)));
        }
        // Nearest first in 1 km bands, then better checked, then name: distance
        // matters most, and within a band the count decides.
        out.sort(Comparator.comparingLong((Result r) -> (long) (r.distanceMetres() / 1000))
                .thenComparing(r -> !r.foundingHub())
                .thenComparingInt(r -> -r.verifiedBy())
                .thenComparing(r -> r.card().getName()));
        return out;
    }

    private static List<String> words(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String w : text.toLowerCase(Locale.ROOT).split("[^\\p{L}\\p{N}]+")) {
            if (!w.isEmpty()) {
                out.add(w);
            }
        }
        return out;
    }

    /**
     * A hub reached by poster code or link, verified or not. The one route in
     * for a hub search will not show; whoever printed the poster vouches for
     * it, not Shalim. Null if no held card has this code, or more than one.
     */
    public synchronized HubCard byPosterCode(String code) {
        if (code == null || code.length() < 16) {
            return null;
        }
        String c = code.toLowerCase(Locale.ROOT);
        List<HubCard> hits = cards.values().stream().filter(x -> x.posterCode().equals(c.substring(0, 16)))
                .toList();
        return hits.size() == 1 ? hits.get(0) : null;
    }

    public synchronized HubCard cardFor(String keyFingerprint) {
        return cards.get(keyFingerprint);
    }

    public synchronized int size() {
        return cards.size();
    }
}
