package org.shalim.trust;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Which hubs a device counts as verified, and by how many checkers, worked
 * out from the cards it holds. Nothing is asked of anyone.
 *
 * <ol>
 *   <li>The trust roots are verified.</li>
 *   <li>A hub is verified if at least one of its proofs verifies against a
 *       ring made <em>entirely</em> of hubs already verified here.</li>
 *   <li>Repeat until nothing changes. The set only grows, so this ends.</li>
 * </ol>
 *
 * <p>So a ring padded with an unverified hub — one the group set up for the
 * purpose, say — does not count on any device, and two hubs that vouch only
 * for each other never become verified unless one of them is checked by a
 * hub that traces back to a root.
 *
 * <p>Devices holding different cards may disagree. That is accepted rather
 * than resolved by asking anyone, as for every count in search.
 */
public final class VerifiedSet {

    /** One hub as its card presents it: key, commitment, fuzzed point and the proofs about it. */
    public record Hub(String keyFingerprint, byte[] commitment, double latitude, double longitude,
                      List<VerificationProof> proofs) {
        public Hub {
            commitment = commitment == null ? null : commitment.clone();
            proofs = proofs == null ? List.of() : List.copyOf(proofs);
        }

        @Override
        public byte[] commitment() {
            return commitment == null ? null : commitment.clone();
        }
    }

    private final Set<String> roots;
    private final Map<String, Hub> hubs;
    private final Map<String, Integer> counts;

    private VerifiedSet(Set<String> roots, Map<String, Hub> hubs, Map<String, Integer> counts) {
        this.roots = roots;
        this.hubs = hubs;
        this.counts = counts;
    }

    public static VerifiedSet compute(Collection<Hub> cards, TrustRoots trustRoots, RingSignatureScheme scheme,
                                      Instant now) {
        Map<String, Hub> byFp = new HashMap<>();
        for (Hub h : cards) {
            if (h != null && h.keyFingerprint() != null) {
                byFp.put(h.keyFingerprint(), h);
            }
        }
        Set<String> roots = new HashSet<>();
        Set<String> verified = new HashSet<>();
        if (trustRoots != null) {
            for (String fp : byFp.keySet()) {
                if (trustRoots.isRoot(fp)) {
                    roots.add(fp);
                    verified.add(fp);
                }
            }
        }
        Map<String, Integer> counts = new HashMap<>();
        if (scheme != null) {
            boolean changed = true;
            while (changed) {
                changed = false;
                for (Hub h : byFp.values()) {
                    int n = VerificationProof.count(h.proofs(), h.keyFingerprint(), scheme,
                            fp -> verified.contains(fp) ? byFp.get(fp).commitment() : null, now);
                    counts.put(h.keyFingerprint(), n);
                    if (n >= 1 && verified.add(h.keyFingerprint())) {
                        changed = true;
                    }
                }
            }
        }
        return new VerifiedSet(roots, byFp, counts);
    }

    public boolean isVerified(String keyFingerprint) {
        return roots.contains(keyFingerprint) || counts.getOrDefault(keyFingerprint, 0) >= 1;
    }

    public boolean isRoot(String keyFingerprint) {
        return roots.contains(keyFingerprint);
    }

    /** Distinct verified hubs that check this one, as this device sees it. Roots may have 0. */
    public int count(String keyFingerprint) {
        return counts.getOrDefault(keyFingerprint, 0);
    }

    /** Verified hubs with a commitment: the only hubs that may stand in a ring. */
    public List<VerifierRing.Candidate> candidates() {
        List<VerifierRing.Candidate> out = new ArrayList<>();
        for (Hub h : hubs.values()) {
            if (isVerified(h.keyFingerprint()) && h.commitment() != null) {
                out.add(new VerifierRing.Candidate(h.keyFingerprint(), h.commitment(), h.latitude(), h.longitude()));
            }
        }
        return out;
    }
}
