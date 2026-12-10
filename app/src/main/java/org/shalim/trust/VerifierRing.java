package org.shalim.trust;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Function;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.Canonical;
import org.shalim.crypto.Merkle;
import org.shalim.hub.HubLocation;

/**
 * The anonymity set a {@link VerificationProof} is made over: which verified
 * hubs, in which order. Only verified hubs are candidates (trust roots, option
 * (b), decided 10 December 2026): a proof says "one of these verified hubs
 * checks me", so an unverified hub cannot vouch for anyone. Decided 6 December 2026: the proof <em>names</em> its ring
 * members by key fingerprint, and small regions are padded with more distant
 * listed hubs.
 *
 * <h2>Why name the members</h2>
 *
 * <p>The pseudo-code had a verifier rebuild the ring from its own cards and
 * compare a hash. That works only when signer and verifier hold exactly the
 * same cards, which fails routinely at region edges and after partitions.
 * Naming the members lets a verifier check exactly the ring that was used.
 * Naming them leaks nothing new: they are listed hubs, public by definition,
 * and the ring says only that the signer is one of them.
 *
 * <h2>What a verifier still requires</h2>
 *
 * <p>A current card for every member, from which it takes the member's
 * commitment. A proof whose ring includes a hub this device has no card for
 * is not counted. Otherwise a hub could pad its own ring with commitments it
 * invented and sign for itself as many times as it liked.
 *
 * <h2>Choosing the ring</h2>
 *
 * <p>The ring is a deterministic function of the subject's position, the
 * cards held and a distance <em>tier</em>, never of the signer's position
 * within it. For each tier in {@link #TIER_RADII_METRES}, nearest first:
 * <ol>
 *   <li>take every candidate except the subject (a hub cannot vouch for
 *       itself) within the tier's radius of the subject;</li>
 *   <li>if fewer than {@link #MIN_SIZE}, pad with the next nearest beyond it,
 *       so that "one of these" is never "one of these two";</li>
 *   <li>keep the nearest {@link #MAX_SIZE};</li>
 *   <li>if the signer is among them, that is the ring.</li>
 * </ol>
 * So a proof reveals only which tier its signer falls in. Swapping a distant
 * signer into a nearby ring would make it the obvious outlier, and growing the
 * ring until it reached the signer would make the signer its furthest member;
 * both were rejected for that reason. A signer outside the nearest
 * {@link #MAX_SIZE} of the widest tier cannot vouch anonymously and makes no
 * proof. If padding cannot reach {@link #MIN_SIZE}, there is no proof either:
 * a count leaked from a ring of three is worse than no count.
 *
 * <p>Because the ring depends only on cards and tier, the same signer gets
 * the same ring epoch after epoch, so comparing rings across epochs narrows
 * nothing down.
 */
public final class VerifierRing {

    /** 20, 40, 80 and 160 miles. The first is the provisional-status radius. */
    public static final double[] TIER_RADII_METRES = {32_187, 64_374, 128_748, 257_495};

    /**
     * Smallest anonymity set a proof may be made over. Three (decided 10
     * December 2026, was five): at launch the only verifiers are the three
     * founding hubs, and "one of the three founding hubs checks this hub" is
     * no more than the size of the network already says. Rings grow on their
     * own as hubs are verified, because a ring takes every verified hub in its
     * tier.
     */
    public static final int MIN_SIZE = 3;

    /**
     * Largest. Bounds proof work and, mostly, size: a proof gossips on its own
     * in one 511-byte card frame, naming each member by a 12-byte fingerprint
     * prefix, so twelve members plus a 192-byte Groth16 proof is about the
     * most that fits (was 32 in stage 5a, before proofs travelled alone).
     */
    public static final int MAX_SIZE = 12;

    /** A verified hub this device holds a card for: its key, commitment and fuzzed map point. */
    public record Candidate(String keyFingerprint, byte[] commitment, double latitude, double longitude) {
        public Candidate {
            commitment = commitment == null ? null : commitment.clone();
        }

        @Override
        public byte[] commitment() {
            return commitment == null ? null : commitment.clone();
        }
    }

    private final List<String> members;
    private final List<byte[]> commitments;

    private VerifierRing(List<String> members, List<byte[]> commitments) {
        this.members = List.copyOf(members);
        this.commitments = commitments.stream().map(byte[]::clone).toList();
    }

    /**
     * Chooses a ring for a proof about {@code subjectKeyFingerprint}, made by
     * {@code signerKeyFingerprint}. Null if no ring of at least
     * {@link #MIN_SIZE} including the signer can be formed.
     */
    public static VerifierRing choose(String subjectKeyFingerprint, double subjectLatitude, double subjectLongitude,
                                  String signerKeyFingerprint, List<Candidate> candidates) {
        if (subjectKeyFingerprint == null || signerKeyFingerprint == null || candidates == null
                || subjectKeyFingerprint.equals(signerKeyFingerprint)) {
            return null;
        }
        List<Candidate> pool = new ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Candidate c : candidates) {
            if (c != null && c.keyFingerprint() != null && c.commitment() != null
                    && !c.keyFingerprint().equals(subjectKeyFingerprint) && seen.add(c.keyFingerprint())) {
                pool.add(c);
            }
        }
        Comparator<Candidate> byDistance = Comparator
                .comparingDouble((Candidate c) -> HubLocation.haversineMetres(subjectLatitude, subjectLongitude,
                        c.latitude(), c.longitude()))
                .thenComparing(Candidate::keyFingerprint);
        pool.sort(byDistance);
        Candidate signer = pool.stream().filter(c -> c.keyFingerprint().equals(signerKeyFingerprint)).findFirst()
                .orElse(null);
        if (signer == null) {
            return null; // an unlisted signer is in no ring and cannot vouch
        }
        List<Candidate> chosen = null;
        for (double radius : TIER_RADII_METRES) {
            List<Candidate> tier = new ArrayList<>();
            for (Candidate c : pool) {
                double d = HubLocation.haversineMetres(subjectLatitude, subjectLongitude, c.latitude(), c.longitude());
                if (d <= radius || tier.size() < MIN_SIZE) {
                    tier.add(c);
                }
            }
            if (tier.size() > MAX_SIZE) {
                tier = new ArrayList<>(tier.subList(0, MAX_SIZE));
            }
            if (tier.contains(signer)) {
                chosen = tier;
                break;
            }
        }
        if (chosen == null || chosen.size() < MIN_SIZE) {
            return null;
        }
        chosen.sort(Comparator.comparing(c -> Bytes.hex(c.commitment())));
        return new VerifierRing(chosen.stream().map(Candidate::keyFingerprint).toList(),
                chosen.stream().map(Candidate::commitment).toList());
    }

    /**
     * The ring a verifier rebuilds from the names in a proof and the cards it
     * holds. Null if any member has no card here, or if the names repeat or
     * include the subject.
     */
    public static VerifierRing resolve(List<String> members, String subjectKeyFingerprint,
                                   Function<String, byte[]> commitmentOf) {
        if (members == null || members.size() < MIN_SIZE || members.size() > MAX_SIZE || commitmentOf == null
                || members.contains(subjectKeyFingerprint) || new java.util.HashSet<>(members).size() != members.size()) {
            return null;
        }
        List<byte[]> commitments = new ArrayList<>();
        for (String m : members) {
            byte[] c = m == null ? null : commitmentOf.apply(m);
            if (c == null) {
                return null;
            }
            commitments.add(c);
        }
        for (int i = 1; i < commitments.size(); i++) {
            if (Bytes.hex(commitments.get(i - 1)).compareTo(Bytes.hex(commitments.get(i))) >= 0) {
                return null; // not in canonical order, or a commitment repeated under two names
            }
        }
        return new VerifierRing(members, commitments);
    }

    /** Merkle root over the commitments, in order. Identifies the ring inside the signed message. */
    public String rootHex() {
        return Bytes.hex(Merkle.root(commitments));
    }

    byte[] digestForMessage() {
        return Canonical.of("shalim.bond.ring.v1").hex(rootHex()).orderedStrings(members).digest();
    }

    public List<String> getMembers() {
        return members;
    }

    public List<byte[]> getCommitments() {
        return commitments.stream().map(byte[]::clone).toList();
    }

    public int size() {
        return members.size();
    }
}
