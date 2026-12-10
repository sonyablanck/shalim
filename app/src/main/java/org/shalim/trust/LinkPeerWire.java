package org.shalim.trust;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.shalim.hub.CensorDecisionLog;
import org.shalim.ml.CensorEngine;
import org.shalim.transport.Wire;

/**
 * {@link LinkPeer} over a hub-to-hub session: the authenticating hub's side
 * ({@link Remote}) and the target's ({@link Server}). Stage 4 made these calls
 * in process; stage 5a carries them over
 * {@link org.shalim.transport.SyncService#call}, which seals each call on an
 * authenticated {@link org.shalim.transport.SecureChannel} session.
 *
 * <h2>The rule the server enforces</h2>
 *
 * <p>Every call that names an authenticating hub is checked against the
 * session's own authenticated key. A hub can only ask for openings, present,
 * deliver statements or propose bonds <em>as itself</em>. In process that
 * was true by construction; over the wire it has to be checked, or any
 * authorised peer could ask for another hub's openings by naming it.
 *
 * <p>A malformed call, or one that names someone else, gets no answer, never
 * an error message.
 */
public final class LinkPeerWire {

    private static final int MAX = TrustWire.MAX;

    private LinkPeerWire() {
    }

    private enum Method {
        NEW_CHALLENGE, OVERLAP_1, OVERLAP_2, REQUEST_LINK, PRESENT_DAILY, HEAD, OPEN, STATEMENT, COSIGN_BOND,
        VERIFICATION_PROOF
    }

    // --- authenticating hub's side ----------------------------------------

    /**
     * A peer reached over a session. {@code caller} sends one request and
     * returns the reply, or null if nothing came back (offline, timed out),
     * which every method maps to its own "no answer".
     */
    public static final class Remote implements LinkPeer {
        private final String keyFingerprint;
        private final byte[] publicKey;
        private final Function<byte[], byte[]> caller;

        public Remote(String keyFingerprint, byte[] publicKey, Function<byte[], byte[]> caller) {
            if (!org.shalim.crypto.Fingerprints.matchesSigningKey(keyFingerprint, publicKey)) {
                throw new IllegalArgumentException("public key does not match fingerprint");
            }
            this.keyFingerprint = keyFingerprint;
            this.publicKey = publicKey.clone();
            this.caller = caller;
        }

        private Wire.Reader call(Method m, Wire.Writer args) {
            byte[] head = Wire.writer().u8(m.ordinal()).done();
            byte[] reply = caller.apply(org.shalim.crypto.Bytes.concat(head, args.done()));
            return reply == null ? null : Wire.reader(reply);
        }

        @Override
        public String keyFingerprint() {
            return keyFingerprint;
        }

        @Override
        public byte[] publicKey() {
            return publicKey.clone();
        }

        @Override
        public byte[] newChallenge() {
            Wire.Reader r = call(Method.NEW_CHALLENGE, Wire.writer());
            return r == null ? null : safe(() -> r.bytes(256));
        }

        @Override
        public List<byte[]> overlapRound1(String auditorKeyFingerprint, List<byte[]> auditorBlinded) {
            Wire.Writer w = Wire.writer().string(auditorKeyFingerprint);
            TrustWire.byteList(w, auditorBlinded);
            Wire.Reader r = call(Method.OVERLAP_1, w);
            return r == null ? null : safe(() -> TrustWire.byteList(r));
        }

        @Override
        public void overlapRound2(String auditorKeyFingerprint, List<byte[]> targetDoubleBlinded) {
            Wire.Writer w = Wire.writer().string(auditorKeyFingerprint);
            TrustWire.byteList(w, targetDoubleBlinded);
            call(Method.OVERLAP_2, w);
        }

        @Override
        public ProberEligibility.Result requestLink(LinkRequest q, Instant now) {
            Wire.Writer w = Wire.writer().string(q.auditorKeyFingerprint()).bytes(q.auditorPublicKey())
                    .bytes(q.auditorEncryptionKey());
            eligibility(w, q.proof());
            w.bytes(q.nonceAnchor());
            TrustWire.date(w, q.chainStart());
            return result(call(Method.REQUEST_LINK, w));
        }

        @Override
        public ProberEligibility.Result presentDaily(String auditorKeyFingerprint, EligibilityProof proof,
                                                     Instant now) {
            Wire.Writer w = Wire.writer().string(auditorKeyFingerprint);
            eligibility(w, proof);
            return result(call(Method.PRESENT_DAILY, w));
        }

        private static ProberEligibility.Result result(Wire.Reader r) {
            ProberEligibility.Result res = r == null ? null : safe(() -> TrustWire.en(r, ProberEligibility.Result.class));
            // No answer is not a refusal of the link, but it is not a presentation either.
            return res == null ? ProberEligibility.Result.NO_VALID_CREDENTIAL : res;
        }

        @Override
        public CensorDecisionLog.SignedTreeHead head(LocalDate day, Instant now) {
            Wire.Writer w = Wire.writer();
            TrustWire.date(w, day);
            Wire.Reader r = call(Method.HEAD, w);
            return r == null ? null : safe(() -> TrustWire.head(r));
        }

        @Override
        public List<CensorDecisionLog.Opening> open(String auditorKeyFingerprint, LocalDate day, byte[] dayNonce,
                                                    int size, Instant now) {
            Wire.Writer w = Wire.writer().string(auditorKeyFingerprint);
            TrustWire.date(w, day);
            w.bytes(dayNonce).u32(size);
            Wire.Reader r = call(Method.OPEN, w);
            return r == null ? null : safe(() -> openings(r));
        }

        @Override
        public boolean deliverStatement(LinkStatement statement, Instant now) {
            Wire.Writer w = Wire.writer();
            TrustWire.statement(w, statement);
            Wire.Reader r = call(Method.STATEMENT, w);
            return r != null && Boolean.TRUE.equals(safe(r::bool));
        }

        @Override
        public AuthBond cosignBond(AuthBond proposal, Instant now) {
            Wire.Writer w = Wire.writer();
            TrustWire.bond(w, proposal);
            Wire.Reader r = call(Method.COSIGN_BOND, w);
            return r == null ? null : safe(() -> TrustWire.bond(r));
        }

        @Override
        public boolean deliverVerificationProof(VerificationProof proof, Instant now) {
            Wire.Writer w = Wire.writer();
            TrustWire.proof(w, proof);
            Wire.Reader r = call(Method.VERIFICATION_PROOF, w);
            return r != null && Boolean.TRUE.equals(safe(r::bool));
        }
    }

    private static <T> T safe(java.util.function.Supplier<T> read) {
        try {
            return read.get();
        } catch (Wire.WireException | IllegalArgumentException e) {
            return null; // a garbled reply is no reply
        }
    }

    // --- target's side ----------------------------------------------------

    /** Answers calls for one target. Hand {@link #handle} to {@code SyncService.answeringPeerCalls}. */
    public static final class Server {
        private final LinkPeer target;
        private final java.util.function.Supplier<Instant> clock;

        public Server(LinkPeer target, java.util.function.Supplier<Instant> clock) {
            this.target = target;
            this.clock = clock;
        }

        /** Null means no answer: unknown method, malformed, or a call made in another hub's name. */
        public byte[] handle(String sessionKeyFingerprint, byte[] request) {
            if (sessionKeyFingerprint == null || request == null || request.length == 0) {
                return null;
            }
            try {
                Wire.Reader r = Wire.reader(request);
                int m = r.u8();
                if (m >= Method.values().length) {
                    return null;
                }
                return dispatch(Method.values()[m], r, sessionKeyFingerprint, clock.get());
            } catch (Wire.WireException | IllegalArgumentException e) {
                return null;
            }
        }

        private byte[] dispatch(Method m, Wire.Reader r, String caller, Instant now) {
            Wire.Writer out = Wire.writer();
            switch (m) {
                case NEW_CHALLENGE -> {
                    r.end();
                    out.bytes(target.newChallenge());
                }
                case OVERLAP_1 -> {
                    String a = r.string(MAX);
                    List<byte[]> blinded = TrustWire.byteList(r);
                    r.end();
                    if (!caller.equals(a) || blinded.size() > 64) {
                        return null;
                    }
                    TrustWire.byteList(out, target.overlapRound1(a, blinded));
                }
                case OVERLAP_2 -> {
                    String a = r.string(MAX);
                    List<byte[]> blinded = TrustWire.byteList(r);
                    r.end();
                    if (!caller.equals(a) || blinded.size() > 64) {
                        return null;
                    }
                    target.overlapRound2(a, blinded);
                }
                case REQUEST_LINK -> {
                    String a = r.string(MAX);
                    byte[] pub = r.bytes(64);
                    byte[] enc = r.bytes(64);
                    EligibilityProof proof = eligibility(r);
                    byte[] anchor = r.bytes(64);
                    LocalDate start = TrustWire.date(r);
                    r.end();
                    if (!caller.equals(a)) {
                        return null;
                    }
                    TrustWire.en(out, target.requestLink(new LinkPeer.LinkRequest(a, pub, enc, proof, anchor, start),
                            now));
                }
                case PRESENT_DAILY -> {
                    String a = r.string(MAX);
                    EligibilityProof proof = eligibility(r);
                    r.end();
                    if (!caller.equals(a)) {
                        return null;
                    }
                    TrustWire.en(out, target.presentDaily(a, proof, now));
                }
                case HEAD -> {
                    LocalDate day = TrustWire.date(r);
                    r.end();
                    TrustWire.head(out, day == null ? null : target.head(day, now));
                }
                case OPEN -> {
                    String a = r.string(MAX);
                    LocalDate day = TrustWire.date(r);
                    byte[] nonce = r.bytes(64);
                    long size = r.u32();
                    r.end();
                    if (!caller.equals(a) || size > 1024) {
                        return null;
                    }
                    List<CensorDecisionLog.Opening> o = target.open(a, day, nonce, (int) size, now);
                    if (o == null) {
                        return null;
                    }
                    openings(out, o);
                }
                case STATEMENT -> {
                    LinkStatement s = TrustWire.statement(r);
                    r.end();
                    if (s == null || !caller.equals(s.getAuthenticatorKeyFingerprint())) {
                        return null;
                    }
                    out.bool(target.deliverStatement(s, now));
                }
                case COSIGN_BOND -> {
                    AuthBond b = TrustWire.bond(r);
                    r.end();
                    if (b == null || !(caller.equals(b.getKeyFingerprintA()) || caller.equals(b.getKeyFingerprintB()))) {
                        return null;
                    }
                    AuthBond signed = target.cosignBond(b, now);
                    if (signed == null) {
                        return null;
                    }
                    TrustWire.bond(out, signed);
                }
                case VERIFICATION_PROOF -> {
                    VerificationProof p = TrustWire.proof(r);
                    r.end();
                    out.bool(p != null && target.deliverVerificationProof(p, now));
                }
                default -> {
                    return null;
                }
            }
            return out.done();
        }
    }

    // --- shared codecs ------------------------------------------------------

    private static void eligibility(Wire.Writer w, EligibilityProof p) {
        w.bool(p != null);
        if (p == null) {
            return;
        }
        w.string(p.getTargetHubKeyFingerprint()).string(p.getAuditingHubKeyFingerprint());
        TrustWire.date(w, p.getEpoch());
        w.bytes(p.getProof()).string(p.getLinkPseudonym()).string(p.getProberPseudonym());
        EpochNullifier n = p.getNullifier();
        w.bool(n != null);
        if (n != null) {
            w.string(n.getNullifier());
            TrustWire.date(w, n.getEpoch());
            w.bytes(n.getShareX()).bytes(n.getShareY());
        }
        w.bytes(p.getChallenge());
    }

    private static EligibilityProof eligibility(Wire.Reader r) {
        if (!r.bool()) {
            return null;
        }
        String target = r.string(MAX);
        String auditor = r.string(MAX);
        LocalDate epoch = TrustWire.date(r);
        byte[] proof = r.bytes(1 << 16);
        String link = r.string(MAX);
        String prober = r.string(MAX);
        EpochNullifier n = null;
        if (r.bool()) {
            n = EpochNullifier.received(r.string(MAX), TrustWire.date(r), r.bytes(64), r.bytes(64));
        }
        byte[] challenge = r.bytes(256);
        return new EligibilityProof(target, auditor, epoch, proof, link, prober, n, challenge);
    }

    private static void openings(Wire.Writer w, List<CensorDecisionLog.Opening> openings) {
        w.u32(openings.size());
        for (CensorDecisionLog.Opening o : openings) {
            CensorDecisionLog.Leaf l = o.getLeaf();
            w.u64(l.getIndex()).string(l.getLeafHash()).bool(l.isPad()).bytes(l.getLeafSalt())
                    .string(l.getTextHash());
            TrustWire.en(w, l.getSurface());
            TrustWire.en(w, l.getDecision());
            w.u32(l.getCategories().size());
            l.getCategories().forEach(c -> TrustWire.en(w, c));
            TrustWire.f32(w, l.getConfidence());
            w.string(l.getActionTaken()).string(l.getCensorPinHash());
            TrustWire.date(w, l.getDay());
            CensorDecisionLog.InclusionProof p = o.getProof();
            w.bool(p != null);
            if (p != null) {
                w.u64(p.getLeafIndex()).u64(p.getTreeSize());
                TrustWire.strings(w, p.getPath());
            }
            w.bytes(o.getEncryptedText()).bytes(o.getPadValue());
        }
    }

    private static List<CensorDecisionLog.Opening> openings(Wire.Reader r) {
        int n = TrustWire.count(r);
        if (n > 1024) {
            throw new Wire.WireException("too many openings");
        }
        List<CensorDecisionLog.Opening> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            long index = r.u64();
            String hash = r.string(MAX);
            boolean pad = r.bool();
            byte[] salt = r.bytes(256);
            String textHash = r.string(MAX);
            CensorEngine.Surface surface = TrustWire.en(r, CensorEngine.Surface.class);
            CensorEngine.Decision decision = TrustWire.en(r, CensorEngine.Decision.class);
            int nc = TrustWire.count(r);
            if (nc > 64) {
                throw new Wire.WireException("too many categories");
            }
            List<CensorEngine.Category> cats = new ArrayList<>();
            for (int j = 0; j < nc; j++) {
                cats.add(TrustWire.en(r, CensorEngine.Category.class));
            }
            float confidence = TrustWire.f32(r);
            String action = r.string(MAX);
            String pin = r.string(MAX);
            LocalDate day = TrustWire.date(r);
            CensorDecisionLog.Leaf leaf = CensorDecisionLog.Leaf.received(index, salt, textHash, surface, decision,
                    cats, confidence, action, pin, day, pad, hash);
            CensorDecisionLog.InclusionProof proof = null;
            if (r.bool()) {
                long li = r.u64();
                long size = r.u64();
                proof = new CensorDecisionLog.InclusionProof(li, size, TrustWire.strings(r));
            }
            out.add(new CensorDecisionLog.Opening(leaf, proof, r.bytes(1 << 16), r.bytes(1 << 16)));
        }
        r.end();
        return out;
    }
}
