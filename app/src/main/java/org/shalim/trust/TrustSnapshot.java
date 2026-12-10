package org.shalim.trust;

import java.util.List;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.EncryptionKeyPair;
import org.shalim.store.EncryptedStore;
import org.shalim.transport.Wire;

/**
 * A hub's trust state as bytes, for {@link EncryptedStore}: links in both
 * directions with their nonce chains, bonds, received bond proofs, audit runs
 * in the window, the probe ledger, heads seen, the nullifier registry, the
 * hub's replay encryption key and its ring identity.
 *
 * <p>Stage 4 kept all of this in memory, so a restart lost every link, and a
 * restarted auditor forgot the evidence behind a suspension. Stored apart from
 * the hub snapshot ({@code "trust-" + hubId}) because it changes daily and the
 * hub record does not, and because a hub with no links has nothing here.
 *
 * <p>What is deliberately not stored: synthetic probe samples and both sides'
 * outcomes, which may hold generated probe text. A restored synthetic run
 * keeps its scores and anomalies, which is all {@link WebOfTrust#assess}
 * reads, but a manual disclosure of a run from before the restart can no
 * longer regenerate its texts. Pending link requests and in-flight PSI-CA
 * rounds are not stored either; they are retried.
 *
 * <p>Retention is applied before saving, as for the hub snapshot.
 */
public final class TrustSnapshot {

    private static final int VERSION = 1;

    private TrustSnapshot() {
    }

    /** The secrets needed to rebuild a {@link PeerAuditor} before its state is restored. */
    public record Keys(byte[] encryptionPrivate, byte[] ringIdentity) {
        public Keys {
            encryptionPrivate = encryptionPrivate == null ? null : encryptionPrivate.clone();
            ringIdentity = ringIdentity == null ? null : ringIdentity.clone();
        }

        public EncryptionKeyPair encryptionKeys() {
            return EncryptionKeyPair.fromPrivate(encryptionPrivate);
        }

        @Override
        public byte[] encryptionPrivate() {
            return encryptionPrivate == null ? null : encryptionPrivate.clone();
        }

        @Override
        public byte[] ringIdentity() {
            return ringIdentity == null ? null : ringIdentity.clone();
        }
    }

    public static String recordName(String hubId) {
        return "trust-" + hubId;
    }

    public static void save(EncryptedStore store, PeerAuditor auditor) {
        auditor.prune(auditor.now());
        store.put(recordName(auditor.hubId()), encode(auditor));
    }

    /** Reads the keys first, so the auditor can be constructed with them. Null if nothing is stored. */
    public static Keys loadKeys(EncryptedStore store, String hubId) {
        return store.get(recordName(hubId)).map(TrustSnapshot::keysOf).orElse(null);
    }

    /** Restores everything else into a freshly built auditor for the same hub. */
    public static boolean loadInto(EncryptedStore store, PeerAuditor auditor) {
        byte[] bytes = store.get(recordName(auditor.hubId())).orElse(null);
        if (bytes == null) {
            return false;
        }
        restore(bytes, auditor);
        return true;
    }

    // --- encode -----------------------------------------------------------

    public static byte[] encode(PeerAuditor a) {
        byte[] enc = a.getEncryptionKeys().exportPrivateForStorage();
        byte[] ring = a.getVouching().identity();
        try {
            Wire.Writer w = Wire.writer().u8(VERSION);
            w.string(a.hubKeyFingerprint()).bytes(enc).bytes(ring);
            WebOfTrust.write(w, a.getWeb());
            ProbeLedger.write(w, a.getLedger());
            ReplayAuditor.write(w, a.getReplay());
            NullifierRegistry.write(w, a.getResponder().getRegistry());
            List<VerificationProof> proofs = a.getVouching().publishableProofs(a.now());
            w.u32(proofs.size());
            proofs.forEach(p -> TrustWire.proof(w, p));
            return w.done();
        } finally {
            Bytes.wipe(enc);
            Bytes.wipe(ring);
        }
    }

    // --- decode -----------------------------------------------------------

    static Keys keysOf(byte[] bytes) {
        try {
            Wire.Reader r = Wire.reader(bytes);
            version(r);
            r.string(TrustWire.MAX);
            return new Keys(r.bytes(64), r.bytes(TrustWire.MAX));
        } catch (Wire.WireException e) {
            throw new CorruptTrustStateException(e.getMessage());
        }
    }

    public static void restore(byte[] bytes, PeerAuditor a) {
        try {
            Wire.Reader r = Wire.reader(bytes);
            version(r);
            String owner = r.string(TrustWire.MAX);
            if (!a.hubKeyFingerprint().equals(owner)) {
                throw new CorruptTrustStateException("trust state belongs to another hub");
            }
            byte[] enc = r.bytes(64);
            r.bytes(TrustWire.MAX);
            if (enc == null || !Bytes.equal(EncryptionKeyPair.fromPrivate(enc).publicKey(),
                    a.getEncryptionKeys().publicKey())) {
                throw new CorruptTrustStateException("auditor built with a different replay key");
            }
            Bytes.wipe(enc);
            WebOfTrust.readInto(r, a.getWeb());
            ProbeLedger.readInto(r, a.getLedger());
            ReplayAuditor.readInto(r, a.getReplay());
            NullifierRegistry.readInto(r, a.getResponder().getRegistry());
            int n = TrustWire.count(r);
            List<VerificationProof> proofs = new java.util.ArrayList<>();
            for (int i = 0; i < n; i++) {
                VerificationProof p = TrustWire.proof(r);
                if (p != null) {
                    proofs.add(p);
                }
            }
            r.end();
            a.getVouching().restoreReceived(proofs);
        } catch (Wire.WireException e) {
            throw new CorruptTrustStateException(e.getMessage());
        }
    }

    private static void version(Wire.Reader r) {
        int v = r.u8();
        if (v != VERSION) {
            throw new CorruptTrustStateException("unsupported trust snapshot version " + v);
        }
    }

    /** Thrown when stored trust state does not decode or is not this hub's. */
    public static final class CorruptTrustStateException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public CorruptTrustStateException(String message) {
            super(message);
        }
    }
}
