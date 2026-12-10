package org.shalim.trust;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import org.shalim.transport.Wire;

/**
 * Small encoding helpers shared by the trust state codecs. Enums go by name,
 * as in {@link org.shalim.store.HubSnapshot}, so a reordered enum in a later
 * release cannot silently change what a stored value means.
 */
final class TrustWire {

    static final int MAX = 16 << 20;
    static final int MAX_ITEMS = 1 << 20;

    private TrustWire() {
    }

    static void en(Wire.Writer w, Enum<?> e) {
        w.string(e == null ? null : e.name());
    }

    static <E extends Enum<E>> E en(Wire.Reader r, Class<E> type) {
        String name = r.string(256);
        if (name == null) {
            return null;
        }
        try {
            return Enum.valueOf(type, name);
        } catch (IllegalArgumentException e) {
            throw new Wire.WireException("unknown " + type.getSimpleName() + " " + name);
        }
    }

    static void date(Wire.Writer w, LocalDate d) {
        w.bool(d != null);
        if (d != null) {
            w.u64(d.toEpochDay());
        }
    }

    static LocalDate date(Wire.Reader r) {
        if (!r.bool()) {
            return null;
        }
        long day = r.u64();
        if (day < -365_243_219_162L || day > 365_241_780_471L) {
            throw new Wire.WireException("date out of range");
        }
        return LocalDate.ofEpochDay(day);
    }

    static void f32(Wire.Writer w, float f) {
        w.u32(Float.floatToIntBits(f) & 0xffffffffL);
    }

    static float f32(Wire.Reader r) {
        return Float.intBitsToFloat((int) r.u32());
    }

    static void f64(Wire.Writer w, double d) {
        w.u64(Double.doubleToLongBits(d));
    }

    static double f64(Wire.Reader r) {
        return Double.longBitsToDouble(r.u64());
    }

    static int count(Wire.Reader r) {
        long n = r.u32();
        if (n > MAX_ITEMS) {
            throw new Wire.WireException("too many items");
        }
        return (int) n;
    }

    static void strings(Wire.Writer w, List<String> values) {
        w.u32(values == null ? 0 : values.size());
        if (values != null) {
            values.forEach(w::string);
        }
    }

    static List<String> strings(Wire.Reader r) {
        int n = count(r);
        List<String> out = new ArrayList<>(Math.min(n, 1024));
        for (int i = 0; i < n; i++) {
            out.add(r.string(MAX));
        }
        return out;
    }

    static void byteList(Wire.Writer w, List<byte[]> values) {
        w.u32(values == null ? 0 : values.size());
        if (values != null) {
            values.forEach(w::bytes);
        }
    }

    static List<byte[]> byteList(Wire.Reader r) {
        int n = count(r);
        List<byte[]> out = new ArrayList<>(Math.min(n, 1024));
        for (int i = 0; i < n; i++) {
            out.add(r.bytes(MAX));
        }
        return out;
    }

    // --- records shared by snapshot and wire --------------------------------

    static void head(Wire.Writer w, org.shalim.hub.CensorDecisionLog.SignedTreeHead h) {
        w.bool(h != null);
        if (h == null) {
            return;
        }
        w.string(h.getHubKeyFingerprint());
        date(w, h.getDay());
        w.u64(h.getSize()).string(h.getRootHash()).string(h.getPreviousHeadHash()).instant(h.getSignedAt())
                .string(h.getSignature());
    }

    static org.shalim.hub.CensorDecisionLog.SignedTreeHead head(Wire.Reader r) {
        if (!r.bool()) {
            return null;
        }
        return org.shalim.hub.CensorDecisionLog.SignedTreeHead.received(r.string(MAX), date(r), r.u64(),
                r.string(MAX), r.string(MAX), r.instant(), r.string(MAX));
    }

    static void statement(Wire.Writer w, LinkStatement s) {
        w.bool(s != null);
        if (s == null) {
            return;
        }
        w.string(s.getAuthenticatorKeyFingerprint()).string(s.getSubjectKeyFingerprint())
                .string(s.getLinkPseudonym());
        en(w, s.getState());
        w.instant(s.getIssuedAt()).instant(s.getExpiresAt()).string(s.signatureHex());
    }

    static LinkStatement statement(Wire.Reader r) {
        if (!r.bool()) {
            return null;
        }
        return LinkStatement.received(r.string(MAX), r.string(MAX), r.string(MAX), en(r, AuthLink.State.class),
                r.instant(), r.instant(), r.string(MAX));
    }

    static void bond(Wire.Writer w, AuthBond b) {
        w.bool(b != null);
        if (b == null) {
            return;
        }
        w.string(b.getBondId()).string(b.getKeyFingerprintA()).string(b.getKeyFingerprintB())
                .instant(b.getFormedAt()).instant(b.getExpiresAt()).bytes(b.getSignatureA()).bytes(b.getSignatureB());
    }

    static AuthBond bond(Wire.Reader r) {
        if (!r.bool()) {
            return null;
        }
        return AuthBond.received(r.string(MAX), r.string(MAX), r.string(MAX), r.instant(), r.instant(),
                r.bytes(MAX), r.bytes(MAX));
    }

    static void proof(Wire.Writer w, VerificationProof p) {
        w.bool(p != null);
        if (p == null) {
            return;
        }
        w.string(p.getSubjectKeyFingerprint()).string(p.getSchemeId()).u64(p.getEpoch());
        strings(w, p.getRingMembers());
        w.string(p.getRingRoot()).string(p.getLinkTag()).bytes(p.getProof());
    }

    static VerificationProof proof(Wire.Reader r) {
        if (!r.bool()) {
            return null;
        }
        String subject = r.string(MAX);
        String scheme = r.string(MAX);
        long epoch = r.u64();
        List<String> ring = strings(r);
        if (ring.size() > VerifierRing.MAX_SIZE) {
            throw new Wire.WireException("ring too large");
        }
        String root = r.string(MAX);
        String tag = r.string(MAX);
        byte[] proof = r.bytes(MAX);
        try {
            return VerificationProof.received(subject, scheme, epoch, ring, root,
                    tag == null ? null : org.shalim.crypto.Bytes.fromHex(tag), proof);
        } catch (IllegalArgumentException e) {
            throw new Wire.WireException("bad link tag");
        }
    }
}
