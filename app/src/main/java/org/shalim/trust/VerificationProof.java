package org.shalim.trust;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.Canonical;

/**
 * What a hub card publishes about who has checked it: proof that <em>some</em>
 * verified hub's link into this one currently counts, without naming which.
 *
 * <h2>What "verified" means (decided 10 December 2026)</h2>
 *
 * <p>A hub is verified by a peer when that peer's admin has joined it as an
 * ordinary member and the peer's {@link AuthLink} into it counts: probes have
 * passed through ordinary membership for long enough, against a censor that
 * behaves. One link in, not a mutual bond. What protects searchers is that
 * an independent hub has sat inside this one; requiring the hub to check back
 * would add participation, not safety.
 *
 * <h2>Why not publish who checked whom</h2>
 *
 * <p>A link from A into B exists only because an admin of A is a member of B.
 * Publishing links would publish a map of which communities' organisers sit in
 * which other communities, which the rest of this design treats as the most
 * dangerous artefact it could build.
 *
 * <h2>What this does instead</h2>
 *
 * <p>The <em>checking</em> hub signs, after each daily run in which its link
 * still counts. It proves membership of a named {@link VerifierRing} of
 * verified hubs through the {@link RingSignatureScheme}, with a link tag
 * bound to (subject, epoch), and hands the proof to the subject over the
 * audit session. The subject puts it on its card. When the link stops
 * counting — suspended, revoked, withdrawn by hand — the checking hub simply
 * stops signing, and within an epoch and a day the proof lapses everywhere.
 *
 * <p>A verifier counts, for one epoch at a time, the distinct link tags among
 * proofs that verify against cards it holds. Two proofs from one checker in
 * one epoch share a tag, so a checker cannot be counted twice. Its proofs in
 * two epochs carry different tags, so counting is never pooled across epochs.
 *
 * <h2>Epochs</h2>
 *
 * <p>Fixed three-day windows counted from 1970-01-01. A proof is valid for
 * its epoch plus one day's grace, so a checker that re-signs a little late
 * does not drop the subject out of search.
 *
 * <h2>What it still leaks</h2>
 * <ul>
 *   <li>The count. A hub checked by five others is visibly better connected
 *       than one checked by one.</li>
 *   <li>Anonymity is only as large as the ring (at least
 *       {@link VerifierRing#MIN_SIZE}), and the ring's tier says roughly how
 *       far away the checker is.</li>
 *   <li>Nothing here stops one group running several hubs. Trust roots and
 *       the default search level of 2 are what contain that
 *       ({@link VerifiedSet}).</li>
 * </ul>
 */
public final class VerificationProof {

    public static final int EPOCH_DAYS = 3;
    public static final Duration GRACE = Duration.ofDays(1);

    private final String subjectKeyFingerprint;
    private final String schemeId;
    private final long epoch;
    private final List<String> ringMembers;
    private final String ringRoot;
    private final byte[] linkTag;
    private final byte[] proof;

    private VerificationProof(String subjectKeyFingerprint, String schemeId, long epoch, List<String> ringMembers,
                      String ringRoot, byte[] linkTag, byte[] proof) {
        this.subjectKeyFingerprint = subjectKeyFingerprint;
        this.schemeId = schemeId;
        this.epoch = epoch;
        this.ringMembers = List.copyOf(ringMembers);
        this.ringRoot = ringRoot;
        this.linkTag = linkTag.clone();
        this.proof = proof.clone();
    }

    /** As received from a peer or read from a card. Nothing is trusted until {@link #verify}. */
    public static VerificationProof received(String subjectKeyFingerprint, String schemeId, long epoch,
                                     List<String> ringMembers, String ringRoot, byte[] linkTag, byte[] proof) {
        if (subjectKeyFingerprint == null || schemeId == null || ringMembers == null || ringRoot == null
                || linkTag == null || proof == null) {
            return null;
        }
        return new VerificationProof(subjectKeyFingerprint, schemeId, epoch, ringMembers, ringRoot, linkTag, proof);
    }

    // --- epochs -----------------------------------------------------------

    public static long epochOf(Instant now) {
        return Math.floorDiv(LocalDate.ofInstant(now, ZoneOffset.UTC).toEpochDay(), EPOCH_DAYS);
    }

    public static Instant epochStart(long epoch) {
        return LocalDate.ofEpochDay(epoch * EPOCH_DAYS).atStartOfDay(ZoneOffset.UTC).toInstant();
    }

    public static Instant expiryOf(long epoch) {
        return epochStart(epoch + 1).plus(GRACE);
    }

    // --- signing ----------------------------------------------------------

    /**
     * The checking hub's side: a proof that it, one of {@code ring}, vouches
     * for {@code subjectKeyFingerprint} this epoch. Null if the scheme is unbound
     * or the identity is not in the ring.
     */
    public static VerificationProof sign(RingSignatureScheme scheme, byte[] signerIdentity, String subjectKeyFingerprint,
                                 VerifierRing ring, Instant now) {
        if (scheme == null || signerIdentity == null || ring == null || subjectKeyFingerprint == null
                || ring.getMembers().contains(subjectKeyFingerprint)) {
            return null;
        }
        long epoch = epochOf(now);
        byte[] scope = scope(subjectKeyFingerprint, epoch);
        RingSignatureScheme.Signature sig = scheme.sign(signerIdentity, ring.getCommitments(), scope,
                message(scheme.schemeId(), subjectKeyFingerprint, epoch, ring));
        if (sig == null || sig.linkTag() == null || sig.proof() == null) {
            return null;
        }
        return new VerificationProof(subjectKeyFingerprint, scheme.schemeId(), epoch, ring.getMembers(), ring.rootHex(),
                sig.linkTag(), sig.proof());
    }

    static byte[] scope(String subject, long epoch) {
        return Canonical.of("shalim.verify.scope.v1").hex(subject).u64(epoch).digest();
    }

    private static byte[] message(String schemeId, String subject, long epoch, VerifierRing ring) {
        return Canonical.of("shalim.verify.proof.v1").string(schemeId).hex(subject).u64(epoch)
                .bytes(ring.digestForMessage()).encode();
    }

    // --- verifying --------------------------------------------------------

    /**
     * Verifies on the searcher's device, against cards it already holds. Makes
     * no network call. {@code commitmentOf} returns a listed hub's current
     * commitment from its card, or null if this device holds no card for it.
     */
    public boolean verify(RingSignatureScheme scheme, Function<String, byte[]> commitmentOf, Instant now) {
        if (scheme == null || !scheme.schemeId().equals(schemeId) || !isCurrent(now)) {
            return false;
        }
        VerifierRing ring = VerifierRing.resolve(ringMembers, subjectKeyFingerprint, commitmentOf);
        if (ring == null || !Bytes.equalHex(ring.rootHex(), ringRoot)) {
            // A member this device has no card for, or whose commitment has
            // since changed. Not counted here; it may be counted elsewhere.
            return false;
        }
        return scheme.verify(new RingSignatureScheme.Signature(linkTag, proof), ring.getCommitments(),
                scope(subjectKeyFingerprint, epoch), message(schemeId, subjectKeyFingerprint, epoch, ring));
    }

    public boolean isCurrent(Instant now) {
        return !now.isBefore(epochStart(epoch)) && now.isBefore(expiryOf(epoch));
    }

    /**
     * Distinct checking hubs these proofs show for {@code subjectKeyFingerprint}:
     * the largest number of distinct link tags among verified proofs of any
     * one epoch. May differ between devices holding different cards; that is
     * accepted rather than resolved by asking anyone.
     */
    public static int count(List<VerificationProof> proofs, String subjectKeyFingerprint, RingSignatureScheme scheme,
                            Function<String, byte[]> commitmentOf, Instant now) {
        if (proofs == null || scheme == null) {
            return 0;
        }
        Map<Long, Set<String>> tagsByEpoch = new HashMap<>();
        for (VerificationProof p : proofs) {
            if (p != null && p.subjectKeyFingerprint.equals(subjectKeyFingerprint)
                    && p.verify(scheme, commitmentOf, now)) {
                tagsByEpoch.computeIfAbsent(p.epoch, e -> new HashSet<>()).add(Bytes.hex(p.linkTag));
            }
        }
        return tagsByEpoch.values().stream().mapToInt(Set::size).max().orElse(0);
    }

    // --- accessors --------------------------------------------------------

    public String getSubjectKeyFingerprint() {
        return subjectKeyFingerprint;
    }

    public String getSchemeId() {
        return schemeId;
    }

    public long getEpoch() {
        return epoch;
    }

    public List<String> getRingMembers() {
        return ringMembers;
    }

    public String getRingRoot() {
        return ringRoot;
    }

    public String getLinkTag() {
        return Bytes.hex(linkTag);
    }

    public byte[] getProof() {
        return proof.clone();
    }

    public Instant getExpiresAt() {
        return expiryOf(epoch);
    }
}
