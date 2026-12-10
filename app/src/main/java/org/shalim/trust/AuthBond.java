package org.shalim.trust;

import java.time.Instant;

/**
 * A mutual authentication: hub A currently authenticates hub B <em>and</em>
 * hub B currently authenticates hub A.
 *
 * <p>Bonds, not links, are what hub search counts. A hub that authenticates
 * others but is authenticated by nobody has zero bonds and does not appear in
 * search above trust level 0, and level 0 shows only provisional hubs. The remedy
 * is a {@link ReciprocityInvite}: the admin asks the hub they authenticate to
 * authenticate them back.
 *
 * <p>A bond is co-signed by both hubs' issuer keys and expires quickly —
 * three days — so it is re-signed as long as both links keep counting and simply
 * lapses when either stops. Nothing announces the lapse. Each side proposes or
 * co-signs only from its own records: its own link out, and the peer's
 * current signed statement about the link in ({@link #mutualFromHere}).
 *
 * <p>A bond is the first piece of trust state in Shalim that leaves a device.
 * It is published on the hub's card as a {@link VerificationProof}, which proves "one
 * of the listed hubs is bonded with this one" without saying which. See that
 * class for why, and for what it still leaks.
 */
public class AuthBond {

    private String bondId;

    /** Both issuer key fingerprints. Held privately by the two parties only. */
    private String keyFingerprintA;
    private String keyFingerprintB;

    private Instant formedAt;

    /** Short. Re-signed daily while both links count. */
    private Instant expiresAt;

    /** Each side's signature over (A, B, expiresAt). */
    private byte[] signatureA;
    private byte[] signatureB;

    public AuthBond() {
        this.bondId = org.shalim.crypto.Bytes.randomId();
    }

    /** Short: re-signed daily while both links count, and lapses silently when either stops. */
    public static final java.time.Duration TTL = java.time.Duration.ofDays(3);

    /**
     * Whether, from one hub's own records, the bond with a peer holds: this
     * hub's link to the peer counts, and the peer's link to this hub counts on
     * a current signed statement. Each side checks its own view; neither takes
     * the other's word for its half.
     */
    public static boolean mutualFromHere(AuthLink outbound, AuthLink inbound, Instant now) {
        return outbound != null && inbound != null && outbound.counts(now) && inbound.countsInbound(now)
                && outbound.getAuthenticatorKeyFingerprint().equals(inbound.getSubjectKeyFingerprint())
                && outbound.getSubjectKeyFingerprint().equals(inbound.getAuthenticatorKeyFingerprint());
    }

    /**
     * The proposing side: a bond signed by this hub, if its own records show
     * both directions counting. Sent to the peer for its co-signature.
     */
    public static AuthBond propose(org.shalim.crypto.Signer ownKey, AuthLink outbound, AuthLink inbound,
                                   Instant now) {
        if (ownKey == null || !ownKey.fingerprint().equals(outbound == null ? null
                : outbound.getAuthenticatorKeyFingerprint()) || !mutualFromHere(outbound, inbound, now)) {
            return null;
        }
        AuthBond b = new AuthBond();
        // Ordered, so both sides build the same record.
        String own = outbound.getAuthenticatorKeyFingerprint();
        String peer = outbound.getSubjectKeyFingerprint();
        boolean ownFirst = own.compareTo(peer) < 0;
        b.keyFingerprintA = ownFirst ? own : peer;
        b.keyFingerprintB = ownFirst ? peer : own;
        b.formedAt = now;
        b.expiresAt = now.plus(TTL);
        b.signAs(ownKey);
        return b;
    }

    /**
     * The receiving side: co-signs a proposal if the proposer's signature is
     * good, the expiry is sane, and this hub's own records also show both
     * directions counting. Null otherwise; a refusal is silent.
     */
    public static AuthBond cosign(AuthBond proposal, org.shalim.crypto.Signer ownKey, AuthLink outbound,
                                  AuthLink inbound, Instant now) {
        if (proposal == null || ownKey == null || outbound == null || !mutualFromHere(outbound, inbound, now)) {
            return null;
        }
        String own = ownKey.fingerprint();
        String peer = outbound.getSubjectKeyFingerprint();
        boolean ownFirst = own.compareTo(peer) < 0;
        if (!(ownFirst ? own : peer).equals(proposal.keyFingerprintA)
                || !(ownFirst ? peer : own).equals(proposal.keyFingerprintB)
                || proposal.expiresAt == null || !proposal.expiresAt.isAfter(now)
                || proposal.expiresAt.isAfter(now.plus(TTL).plus(java.time.Duration.ofMinutes(10)))) {
            return null;
        }
        byte[] peerSig = ownFirst ? proposal.signatureB : proposal.signatureA;
        if (peerSig == null || outbound.getSubjectPublicKey() == null
                || !org.shalim.crypto.Ed25519.verify(outbound.getSubjectPublicKey(), proposal.payload(), peerSig)) {
            return null;
        }
        AuthBond b = received(proposal.bondId, proposal.keyFingerprintA, proposal.keyFingerprintB, now,
                proposal.expiresAt, proposal.signatureA, proposal.signatureB);
        b.signAs(ownKey);
        return b;
    }

    /** A bond as carried over the wire or read from storage. Nothing is trusted until verified. */
    public static AuthBond received(String bondId, String keyFingerprintA, String keyFingerprintB, Instant formedAt,
                                    Instant expiresAt, byte[] signatureA, byte[] signatureB) {
        AuthBond b = new AuthBond();
        if (bondId != null) {
            b.bondId = bondId;
        }
        b.keyFingerprintA = keyFingerprintA;
        b.keyFingerprintB = keyFingerprintB;
        b.formedAt = formedAt;
        b.expiresAt = expiresAt;
        b.signatureA = signatureA == null ? null : signatureA.clone();
        b.signatureB = signatureB == null ? null : signatureB.clone();
        return b;
    }

    public boolean isCurrent(Instant now) {
        return expiresAt != null && now.isBefore(expiresAt) && signatureA != null && signatureB != null;
    }

    byte[] payload() {
        return org.shalim.crypto.Canonical.of("shalim.bond.v1").hex(keyFingerprintA).hex(keyFingerprintB)
                .instant(expiresAt).encode();
    }

    /** One side's co-signature. Returns false if the signer is neither party. */
    public boolean signAs(org.shalim.crypto.Signer key) {
        String fp = key.fingerprint();
        if (fp.equals(keyFingerprintA)) {
            signatureA = key.sign(payload());
            return true;
        }
        if (fp.equals(keyFingerprintB)) {
            signatureB = key.sign(payload());
            return true;
        }
        return false;
    }

    public boolean verify(byte[] publicKeyA, byte[] publicKeyB) {
        return publicKeyA != null && publicKeyB != null && signatureA != null && signatureB != null
                && org.shalim.crypto.Ed25519.verify(publicKeyA, payload(), signatureA)
                && org.shalim.crypto.Ed25519.verify(publicKeyB, payload(), signatureB);
    }

    public String otherParty(String ownKeyFingerprint) {
        return ownKeyFingerprint.equals(keyFingerprintA) ? keyFingerprintB : keyFingerprintA;
    }

    // --- accessors --------------------------------------------------------

    public String getBondId() {
        return bondId;
    }

    public String getKeyFingerprintA() {
        return keyFingerprintA;
    }

    public String getKeyFingerprintB() {
        return keyFingerprintB;
    }

    public Instant getFormedAt() {
        return formedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public byte[] getSignatureA() {
        return signatureA == null ? null : signatureA.clone();
    }

    public byte[] getSignatureB() {
        return signatureB == null ? null : signatureB.clone();
    }
}
