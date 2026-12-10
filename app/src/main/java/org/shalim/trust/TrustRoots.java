package org.shalim.trust;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.shalim.crypto.Canonical;
import org.shalim.crypto.Ed25519;
import org.shalim.crypto.Fingerprints;
import org.shalim.crypto.Signer;
import org.shalim.transport.Wire;

/**
 * The founding hubs every device starts from (trust roots, option (b),
 * decided 10 December 2026).
 *
 * <p>Nothing else in Shalim needs a centre, but "verified by a peer" does:
 * without a starting point, two hubs run by one group can verify each other
 * and both appear in search. So verification is anchored. The roots are the
 * hubs that Dana and colleagues set up, which verify each other; every other
 * hub is verified only by a check from a hub that is itself verified, tracing
 * back to them ({@link VerifiedSet}).
 *
 * <h2>Who can change the list (question 34, decided 10 December 2026)</h2>
 *
 * <p>No single key. The founding admins each hold their own <em>founder
 * key</em>, and a root list counts only with valid signatures from at least
 * {@link #DEFAULT_THRESHOLD} of them, in the spirit of the key ceremonies
 * that protect the internet's DNS root: several named holders must take part,
 * and no one of them can act alone. With three founders and a threshold of
 * two:
 * <ul>
 *   <li>one founder's key lost, or one founder unavailable, does not freeze
 *       the list;</li>
 *   <li>one founder's key seized or one founder coerced cannot change it;</li>
 *   <li>one founder cannot veto a change the other two agree on.</li>
 * </ul>
 * A threshold of three would make the list unchangeable after any single
 * loss, so it was not the default; {@link #verify} takes the threshold as a
 * parameter so it can be raised.
 *
 * <p>These are ordinary Ed25519 signatures counted together, not a threshold
 * signature scheme: nothing to write by hand, every signature checkable on
 * its own, and which founders signed is visible, which is fine because the
 * founders are public. Founder keys are pinned in each release. A signed list
 * can then also be gossiped between releases, so adding a root does not wait
 * for one. A device keeps the highest version it has seen and refuses an
 * older one, so a stale list cannot be replayed to bring back a removed root.
 * Changing the founder keys themselves takes a release.
 */
public final class TrustRoots {

    public static final int MAX_ROOTS = 64;
    public static final int DEFAULT_THRESHOLD = 2;

    private final long version;
    private final Instant issuedAt;
    private final Set<String> roots;
    private final List<byte[]> signatures;

    private TrustRoots(long version, Instant issuedAt, Set<String> roots, List<byte[]> signatures) {
        this.version = version;
        this.issuedAt = issuedAt;
        this.roots = java.util.Collections.unmodifiableSet(new TreeSet<>(roots));
        this.signatures = signatures.stream().map(byte[]::clone).toList();
    }

    /** An unsigned list for the founders to sign in turn. */
    public static TrustRoots draft(long version, Instant issuedAt, List<String> rootFingerprints) {
        if (rootFingerprints == null || rootFingerprints.isEmpty() || rootFingerprints.size() > MAX_ROOTS
                || version < 1 || issuedAt == null) {
            throw new IllegalArgumentException("a root list needs 1 to " + MAX_ROOTS + " roots and a version");
        }
        return new TrustRoots(version, issuedAt, new TreeSet<>(rootFingerprints), List.of());
    }

    /** One founder adds their signature. Each founder signs on their own device. */
    public TrustRoots signedBy(Signer founderKey) {
        List<byte[]> more = new ArrayList<>(signatures);
        more.add(Wire.writer().fixed(founderKey.publicKey(), 32).fixed(founderKey.sign(payload()), 64).done());
        return new TrustRoots(version, issuedAt, roots, more);
    }

    /** Tests and tooling: a list signed by several founders at once. */
    public static TrustRoots sign(List<? extends Signer> founders, long version, Instant issuedAt,
                                  List<String> rootFingerprints) {
        TrustRoots t = draft(version, issuedAt, rootFingerprints);
        for (Signer f : founders) {
            t = t.signedBy(f);
        }
        return t;
    }

    private byte[] payload() {
        return Canonical.of("shalim.roots.v2").u64(version).instant(issuedAt)
                .orderedStrings(List.copyOf(roots)).encode();
    }

    public byte[] encode() {
        Wire.Writer w = Wire.writer().u64(version).instant(issuedAt);
        TrustWire.strings(w, List.copyOf(roots));
        w.u8(signatures.size());
        signatures.forEach(w::small);
        return w.done();
    }

    /**
     * Decodes and checks a list against the founder keys pinned in this
     * release. Null unless at least {@code threshold} <em>distinct</em> pinned
     * founders signed it, it decodes, and it is not older than
     * {@code notOlderThan} (the version this device already holds; 0 if none).
     * Signatures by keys that are not pinned are ignored, never counted.
     */
    public static TrustRoots verify(byte[] encoded, List<byte[]> founderKeys, int threshold, long notOlderThan) {
        if (encoded == null || founderKeys == null || threshold < 1 || threshold > founderKeys.size()) {
            return null;
        }
        try {
            Wire.Reader r = Wire.reader(encoded);
            long version = r.u64();
            Instant issuedAt = r.instant();
            List<String> list = TrustWire.strings(r);
            int n = r.u8();
            List<byte[]> sigs = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                sigs.add(r.small());
            }
            r.end();
            Set<String> set = new TreeSet<>(list);
            if (version < Math.max(1, notOlderThan) || set.isEmpty() || set.size() > MAX_ROOTS
                    || set.size() != list.size() || issuedAt == null) {
                return null;
            }
            TrustRoots candidate = new TrustRoots(version, issuedAt, set, sigs);
            Set<String> pinned = new HashSet<>();
            for (byte[] k : founderKeys) {
                pinned.add(Fingerprints.signingKey(k));
            }
            Set<String> signers = new HashSet<>();
            byte[] payload = candidate.payload();
            for (byte[] s : sigs) {
                if (s == null || s.length != 96) {
                    continue;
                }
                byte[] key = java.util.Arrays.copyOfRange(s, 0, 32);
                String fp = Fingerprints.signingKey(key);
                if (pinned.contains(fp) && Ed25519.verify(key, payload, java.util.Arrays.copyOfRange(s, 32, 96))) {
                    signers.add(fp);
                }
            }
            return signers.size() >= threshold ? candidate : null;
        } catch (Wire.WireException | IllegalArgumentException e) {
            return null;
        }
    }

    public boolean isRoot(String keyFingerprint) {
        return keyFingerprint != null && roots.contains(keyFingerprint);
    }

    public Set<String> getRoots() {
        return roots;
    }

    public long getVersion() {
        return version;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    @Override
    public String toString() {
        return "TrustRoots v" + version + " " + roots.size() + " roots, " + signatures.size() + " signatures";
    }
}
