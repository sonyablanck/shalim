package org.shalim.testing;

import java.util.List;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.Canonical;
import org.shalim.trust.RingSignatureScheme;

/**
 * A ring "signature" in the open: the proof is the identity itself. It checks
 * membership and the link tag exactly as a real scheme must, and hides
 * nothing, which is why it lives in the test tree and must never ship.
 */
public final class OpenRingScheme implements RingSignatureScheme {

    @Override
    public String schemeId() {
        return "test-open-ring-v1";
    }

    @Override
    public byte[] newIdentity() {
        return Bytes.random(32);
    }

    @Override
    public byte[] commitment(byte[] identity) {
        return Canonical.of("test.ring.commitment").bytes(identity).digest();
    }

    private static byte[] tag(byte[] identity, byte[] scope) {
        return Canonical.of("test.ring.tag").bytes(scope).bytes(identity).digest();
    }

    private static byte[] mac(byte[] identity, byte[] message) {
        return Canonical.of("test.ring.mac").bytes(identity).bytes(message).digest();
    }

    @Override
    public Signature sign(byte[] identity, List<byte[]> ring, byte[] scope, byte[] message) {
        byte[] c = commitment(identity);
        if (ring.stream().noneMatch(x -> Bytes.equal(x, c))) {
            return null;
        }
        return new Signature(tag(identity, scope), Bytes.concat(identity, mac(identity, message)));
    }

    @Override
    public boolean verify(Signature signature, List<byte[]> ring, byte[] scope, byte[] message) {
        byte[] p = signature.proof();
        if (p == null || p.length != 64) {
            return false;
        }
        byte[] identity = java.util.Arrays.copyOfRange(p, 0, 32);
        byte[] c = commitment(identity);
        return ring.stream().anyMatch(x -> Bytes.equal(x, c))
                && Bytes.equal(signature.linkTag(), tag(identity, scope))
                && Bytes.equal(java.util.Arrays.copyOfRange(p, 32, 64), mac(identity, message));
    }
}
