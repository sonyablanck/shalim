package org.shalim.trust;

import java.time.Instant;
import org.shalim.crypto.Signer;

/**
 * Forms bonds: co-signed records that two hubs currently check each other.
 * Runs inside each hub's daily audit, over the same session as replay.
 *
 * <p>Since 10 December 2026, bonds are not what search counts: search counts
 * links in ({@link VerificationProof}, made by {@link Vouching}). Bonds remain
 * the mutual record that both directions count, which each hub's own
 * standing and admins can use, and which never leaves the two hubs.
 *
 * <ol>
 *   <li>A checks its own records: its link to B counts, and B's latest signed
 *       statement says B's link to A counts ({@link AuthBond#mutualFromHere}).</li>
 *   <li>A signs a bond proposal and sends it. B checks the same from its own
 *       records, checks A's signature, co-signs and returns it. Both hold the
 *       bond; it lapses in three days unless renewed.</li>
 * </ol>
 */
public final class BondExchange {

    /** What one exchange achieved. */
    public enum Outcome {
        NOT_MUTUAL,
        REFUSED,
        BONDED
    }

    private final Signer hubKey;
    private final WebOfTrust web;

    BondExchange(Signer hubKey, WebOfTrust web) {
        this.hubKey = hubKey;
        this.web = web;
    }

    /** One exchange with a reachable peer. */
    public Outcome exchangeWith(LinkPeer peer, Instant now) {
        String peerFp = peer.keyFingerprint();
        AuthLink out = web.outboundTo(peerFp);
        AuthLink in = web.inboundFrom(peerFp);
        AuthBond proposal = AuthBond.propose(hubKey, out, in, now);
        if (proposal == null) {
            return Outcome.NOT_MUTUAL;
        }
        AuthBond back = peer.cosignBond(proposal, now);
        if (back == null || !back.getKeyFingerprintA().equals(proposal.getKeyFingerprintA())
                || !back.getKeyFingerprintB().equals(proposal.getKeyFingerprintB())
                || !back.getExpiresAt().equals(proposal.getExpiresAt())) {
            return Outcome.REFUSED;
        }
        boolean ownFirst = hubKey.fingerprint().equals(back.getKeyFingerprintA());
        byte[] a = ownFirst ? hubKey.publicKey() : out.getSubjectPublicKey();
        byte[] b = ownFirst ? out.getSubjectPublicKey() : hubKey.publicKey();
        return back.verify(a, b) && web.addBond(back, now) ? Outcome.BONDED : Outcome.REFUSED;
    }

    /** Co-signs a peer's proposal if this hub's own records agree. */
    public AuthBond cosign(AuthBond proposal, Instant now) {
        if (proposal == null) {
            return null;
        }
        String peerFp = proposal.otherParty(hubKey.fingerprint());
        AuthBond signed = AuthBond.cosign(proposal, hubKey, web.outboundTo(peerFp), web.inboundFrom(peerFp), now);
        if (signed != null) {
            web.addBond(signed, now);
        }
        return signed;
    }
}
