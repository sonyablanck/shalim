package org.shalim.trust;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.shalim.crypto.Signer;

/**
 * Makes and keeps {@link VerificationProof}s. Runs inside each hub's daily
 * audit, over the same session as replay, and nowhere else.
 *
 * <h2>Checking side</h2>
 * <p>After a daily run in which this hub's link into a peer still counts,
 * {@link #vouchFor} signs a proof that one of a ring of verified hubs checks
 * the peer this epoch, and the auditor hands it over. Withdrawal is simply
 * not signing: a link that is suspended, revoked or withdrawn by hand
 * ({@link PeerAuditor#withdraw}) gets no new proof, and the old one lapses
 * within an epoch and a day.
 *
 * <h2>Checked side</h2>
 * <p>{@link #acceptProof} keeps proofs others made about this hub, for its
 * card. They are verified here where this instance holds every ring member's
 * card, kept unverified otherwise (searchers check again anyway), and capped
 * per epoch so a checker cannot stuff the card.
 *
 * <p>With no {@link RingSignatureScheme} bound, nothing is made or accepted.
 * That is the fail-closed state outside the tests: no hub other than a trust
 * root appears in search.
 */
public final class Vouching {

    /** Most proofs kept per epoch for this hub's card. */
    public static final int MAX_PROOFS_PER_EPOCH = 16;

    /**
     * What this hub knows of <em>verified</em> hubs, from cards it holds and
     * the trust roots ({@link VerifiedSet}). Positions are the fuzzed map
     * points the cards publish. The discovery layer's directory implements it.
     */
    public interface VerifierDirectory {
        /** Every verified hub this instance holds a current card for, itself included if verified. */
        List<VerifierRing.Candidate> verifiedCandidates(Instant now);

        /** Where a hub's card puts it, verified or not; null if no card is held. */
        VerifierRing.Candidate locate(String keyFingerprint, Instant now);

        /** A verified hub's current commitment, or null if it is not verified here or has no card. */
        default byte[] commitmentOf(String keyFingerprint, Instant now) {
            for (VerifierRing.Candidate c : verifiedCandidates(now)) {
                if (c.keyFingerprint().equals(keyFingerprint)) {
                    return c.commitment();
                }
            }
            return null;
        }
    }

    private final Signer hubKey;
    private final WebOfTrust web;
    private RingSignatureScheme scheme;
    private byte[] identity;
    private VerifierDirectory directory;
    private final List<VerificationProof> received = new ArrayList<>();

    Vouching(Signer hubKey, WebOfTrust web) {
        this.hubKey = hubKey;
        this.web = web;
    }

    synchronized void configure(RingSignatureScheme scheme, byte[] identity, VerifierDirectory directory) {
        this.scheme = scheme;
        this.identity = identity == null ? null : identity.clone();
        this.directory = directory;
    }

    /** This hub's commitment for its own card. Null with no scheme bound. */
    public synchronized byte[] ownCommitment() {
        return scheme == null || identity == null ? null : scheme.commitment(identity);
    }

    // --- checking side -------------------------------------------------------

    /**
     * A proof that this hub, one of a ring of verified hubs, checks
     * {@code subjectKeyFingerprint} this epoch. Null unless this hub's link
     * into the subject counts, this hub is itself verified (it is in no ring
     * otherwise), and a ring of at least {@link VerifierRing#MIN_SIZE} exists.
     */
    public synchronized VerificationProof vouchFor(String subjectKeyFingerprint, Instant now) {
        AuthLink link = web.outboundTo(subjectKeyFingerprint);
        if (scheme == null || identity == null || directory == null || link == null || !link.counts(now)) {
            return null;
        }
        VerifierRing.Candidate subject = directory.locate(subjectKeyFingerprint, now);
        if (subject == null) {
            return null; // no card for the subject: a proof would have nowhere to go
        }
        VerifierRing ring = VerifierRing.choose(subjectKeyFingerprint, subject.latitude(), subject.longitude(),
                hubKey.fingerprint(), directory.verifiedCandidates(now));
        return VerificationProof.sign(scheme, identity, subjectKeyFingerprint, ring, now);
    }

    // --- checked side -------------------------------------------------------

    /**
     * Keeps a proof another hub made about this one. Refused if not about
     * this hub, not current, from another scheme, or verifiable here and wrong.
     */
    public synchronized boolean acceptProof(VerificationProof proof, Instant now) {
        if (proof == null || scheme == null || !hubKey.fingerprint().equals(proof.getSubjectKeyFingerprint())
                || !scheme.schemeId().equals(proof.getSchemeId()) || !proof.isCurrent(now)) {
            return false;
        }
        boolean resolvable = directory != null && VerifierRing.resolve(proof.getRingMembers(),
                proof.getSubjectKeyFingerprint(), fp -> directory.commitmentOf(fp, now)) != null;
        if (resolvable && !proof.verify(scheme, fp -> directory.commitmentOf(fp, now), now)) {
            return false;
        }
        received.removeIf(p -> !p.isCurrent(now)
                || (p.getEpoch() == proof.getEpoch() && p.getLinkTag().equals(proof.getLinkTag())));
        long sameEpoch = received.stream().filter(p -> p.getEpoch() == proof.getEpoch()).count();
        if (sameEpoch >= MAX_PROOFS_PER_EPOCH) {
            return false;
        }
        received.add(proof);
        return true;
    }

    /** Current proofs for this hub's card. */
    public synchronized List<VerificationProof> publishableProofs(Instant now) {
        received.removeIf(p -> !p.isCurrent(now));
        return List.copyOf(received);
    }

    public synchronized RingSignatureScheme getScheme() {
        return scheme;
    }

    synchronized void wipe() {
        received.clear();
        if (identity != null) {
            org.shalim.crypto.Bytes.wipe(identity);
        }
        identity = null;
    }

    synchronized byte[] identity() {
        return identity == null ? null : identity.clone();
    }

    synchronized void restoreReceived(List<VerificationProof> proofs) {
        received.clear();
        received.addAll(proofs);
    }
}
