package org.shalim.discovery;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.shalim.crypto.Bytes;
import org.shalim.transport.Wire;
import org.shalim.trust.VerificationProof;
import org.shalim.trust.VerifierRing;

/**
 * What travels in a card frame ({@code SyncService.gossip}): either a core
 * {@link HubCard} or one {@link VerificationProof}, told apart by the first
 * byte (decided 6 December 2026: a small signed core, with proofs gossiped
 * separately, since they refresh every three days and the core rarely does).
 *
 * <p>A proof here is compact. Fingerprints, the ring root and the link tag go
 * as raw bytes, and ring members as {@link #PREFIX_BYTES}-byte fingerprint
 * prefixes, expanded on receipt against the cards this device holds. A
 * prefix that matches no card, or more than one, leaves the proof unexpanded,
 * which means not counted here, exactly as for a ring member with no card.
 * A 96-bit prefix cannot be ground to collide with a real hub's key at any
 * practical cost, and a collision would only make a proof uncountable.
 */
public final class CardGossip {

    public static final int KIND_CORE = 1;
    public static final int KIND_PROOF = 2;
    public static final int PREFIX_BYTES = 12;

    private CardGossip() {
    }

    public static int kindOf(byte[] item) {
        return item == null || item.length == 0 ? -1 : item[0] & 0xff;
    }

    public static byte[] encodeProof(VerificationProof p) {
        Wire.Writer w = Wire.writer().u8(KIND_PROOF).fixed(Bytes.fromHex(p.getSubjectKeyFingerprint()), 32)
                .smallString(p.getSchemeId()).u64(p.getEpoch()).u8(p.getRingMembers().size());
        for (String m : p.getRingMembers()) {
            w.fixed(java.util.Arrays.copyOf(Bytes.fromHex(m), PREFIX_BYTES), PREFIX_BYTES);
        }
        return w.fixed(Bytes.fromHex(p.getRingRoot()), 32).fixed(Bytes.fromHex(p.getLinkTag()), 32)
                .bytes(p.getProof()).done();
    }

    /**
     * Decodes a gossiped proof, expanding member prefixes with
     * {@code expand} (prefix hex to the one full fingerprint of a held card,
     * or null). Null if malformed or any prefix does not expand.
     */
    public static VerificationProof decodeProof(byte[] item, Function<String, String> expand) {
        try {
            Wire.Reader r = Wire.reader(item);
            if (r.u8() != KIND_PROOF) {
                return null;
            }
            String subject = Bytes.hex(r.fixed(32));
            String scheme = r.smallString();
            long epoch = r.u64();
            int n = r.u8();
            if (n < VerifierRing.MIN_SIZE || n > VerifierRing.MAX_SIZE) {
                return null;
            }
            List<String> members = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                String full = expand.apply(Bytes.hex(r.fixed(PREFIX_BYTES)));
                if (full == null) {
                    return null;
                }
                members.add(full);
            }
            String root = Bytes.hex(r.fixed(32));
            byte[] tag = r.fixed(32);
            byte[] proof = r.bytes(1024);
            r.end();
            return VerificationProof.received(subject, scheme, epoch, members, root, tag, proof);
        } catch (Wire.WireException | IllegalArgumentException e) {
            return null;
        }
    }
}
