package org.shalim.trust;

import java.util.List;

/**
 * The seam for anonymous, linkable membership proofs: "the signer is one of
 * these listed hubs, and here is a tag that is the same every time this
 * signer signs in this scope". Used by {@link VerificationProof} now, and meant to
 * serve skill credentials and the prober credential (question 18) too.
 *
 * <h2>Chosen construction (decided 6 December 2026)</h2>
 *
 * <p>Semaphore v3 / RLN style, not a classic linkable ring signature:
 * <ul>
 *   <li><b>Identity</b>: two random secrets held only by the hub's instances.
 *       The public commitment is a hash of them (Poseidon in the circuit).</li>
 *   <li><b>Ring</b>: a Merkle tree of the listed hubs' commitments.</li>
 *   <li><b>Link tag</b>: hash(scope, identity nullifier secret).</li>
 *   <li><b>Proof</b>: Groth16 over BLS12-381 that the signer knows the
 *       secrets behind one leaf and computed the tag honestly.</li>
 * </ul>
 *
 * <p>Why: after the December 2026 disclosures (EdDSA, pairing-based
 * cryptography and 256-bit curves flagged, X25519 suspected), anonymity
 * must not rest on discrete log or pairings, because every bond proof ever
 * gossiped can be recorded. A classic LSAG link tag is {@code x·H(P)}, so a
 * discrete-log break would name the signer of every recorded proof — the bond
 * graph. Here anonymity rests on the proof revealing nothing and on hash
 * preimage resistance, so it survives such a break. Only soundness rests on
 * pairings: a break would allow forged proofs from then on, which are current
 * and replaceable, not past ones de-anonymised.
 *
 * <h2>Requirements on any implementation</h2>
 * <ol>
 *   <li>The link tag is a function of the signer's secret and the scope only,
 *       computed with a hash, never a group operation on the secret.</li>
 *   <li>Proofs are zero-knowledge, perfectly or statistically, including
 *       against whoever ran the setup: verify the CRS is well formed.</li>
 *   <li>The ring is passed explicitly, in the order given. The scheme must
 *       refuse a signer whose commitment is not in it.</li>
 *   <li>Commitments are fixed-length and carry no information beyond the
 *       hash.</li>
 * </ol>
 *
 * <p>There is <strong>no implementation in the main tree</strong>, as with
 * {@link MemberCredentialScheme}. Until one is bound, no bond proof can be
 * made or counted, so outside the tests no hub appears in search above trust
 * level 0. The tests use a scheme that signs in the open, which is exactly
 * what must never ship.
 */
public interface RingSignatureScheme {

    /** Identifies the scheme and its parameters, e.g. a circuit and CRS hash. Bound into every proof. */
    String schemeId();

    /** A fresh identity secret. Stays on the hub's own instances; persisted encrypted. */
    byte[] newIdentity();

    /** The public commitment published on the hub's card. Deterministic in the identity. */
    byte[] commitment(byte[] identity);

    /**
     * Proves that the identity's commitment is in {@code ring}, with a link
     * tag bound to {@code scope}, over {@code message}. Null if the identity
     * is not in the ring.
     */
    Signature sign(byte[] identity, List<byte[]> ring, byte[] scope, byte[] message);

    /** Checks a signature against the same ring, scope and message. */
    boolean verify(Signature signature, List<byte[]> ring, byte[] scope, byte[] message);

    /** A proof and its link tag. */
    record Signature(byte[] linkTag, byte[] proof) {
        public Signature {
            linkTag = linkTag == null ? null : linkTag.clone();
            proof = proof == null ? null : proof.clone();
        }

        @Override
        public byte[] linkTag() {
            return linkTag == null ? null : linkTag.clone();
        }

        @Override
        public byte[] proof() {
            return proof == null ? null : proof.clone();
        }
    }
}
