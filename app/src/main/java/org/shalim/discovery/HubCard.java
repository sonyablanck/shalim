package org.shalim.discovery;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.Canonical;
import org.shalim.crypto.Ed25519;
import org.shalim.crypto.Fingerprints;
import org.shalim.crypto.Signer;
import org.shalim.ml.CensorEngine;
import org.shalim.ml.Verdict;
import org.shalim.transport.Wire;

/**
 * A hub's public card: the signed core that strangers' devices gossip, and
 * all that search ever shows. Fits one 511-byte frame.
 *
 * <h2>What is on it (decided 10 December 2026)</h2>
 * <ul>
 *   <li>Name, at most {@link #MAX_NAME_CHARS} characters.</li>
 *   <li>A description of at most {@link #MAX_DESCRIPTION_CHARS} characters
 *       ({@link #MAX_DESCRIPTION_BYTES} bytes, which binds for non-Latin
 *       scripts), screened by TinyCensor at {@code HUB_PROFILE} when issued
 *       <em>and again on every device that receives it</em>. A hub that
 *       tampers with its own censor cannot slip a description past everyone
 *       else's.</li>
 *   <li>Up to three skills, as {@link SkillTaxonomy} ids ({@link CardSkills}).</li>
 *   <li>Whether the admins take onboarding-meeting requests, and the key to
 *       seal them to ({@link OnboardingRequest}).</li>
 *   <li>A map point rounded to two decimal places (about 1.1 km), however
 *       precisely the hub itself is located. None for an unlisted hub, which
 *       never appears in search but can still be reached by poster code.</li>
 *   <li>The hub's ring commitment, so it can stand in rings once verified.</li>
 *   <li>Its creation date and the card's issue time.</li>
 * </ul>
 *
 * <p><strong>Not on it:</strong> the street address (sent only to someone
 * whose onboarding request an admin accepts), any website (a URL and the page
 * behind it would both need vetting, and a link is a phishing route), any
 * member, and any record of who checks the hub. Verification proofs travel
 * separately ({@link CardGossip}); they authenticate themselves, so the core
 * need not reference them, and the core stays unchanged while they refresh
 * every three days.
 */
public final class HubCard {

    public static final int MAX_NAME_CHARS = 40;
    public static final int MAX_NAME_BYTES = 80;
    public static final int MAX_DESCRIPTION_CHARS = 150;
    public static final int MAX_DESCRIPTION_BYTES = 240;
    /** A card frame carries 512 bytes less the one-byte message type. */
    public static final int MAX_ENCODED_BYTES = 511;
    /** Shown as possibly out of date after this; the hub re-issues daily. */
    public static final Duration STALE_AFTER = Duration.ofDays(3);
    private static final Duration FUTURE_SKEW = Duration.ofMinutes(10);
    private static final int VERSION = 1;

    private final byte[] issuerPublicKey;
    private final String issuerKeyFingerprint;
    private final byte[] onboardingKey;
    private final byte[] ringCommitment;
    private final String name;
    private final String description;
    private final List<Integer> skillIds;
    private final Double latitude;
    private final Double longitude;
    private final LocalDate createdOn;
    private final Instant issuedAt;
    private final boolean acceptsOnboarding;
    private final byte[] signature;

    private HubCard(byte[] issuerPublicKey, byte[] onboardingKey, byte[] ringCommitment, String name,
                    String description, List<Integer> skillIds, Double latitude, Double longitude,
                    LocalDate createdOn, Instant issuedAt, boolean acceptsOnboarding, byte[] signature) {
        this.issuerPublicKey = issuerPublicKey.clone();
        this.issuerKeyFingerprint = Fingerprints.signingKey(issuerPublicKey);
        this.onboardingKey = onboardingKey == null ? null : onboardingKey.clone();
        this.ringCommitment = ringCommitment == null ? null : ringCommitment.clone();
        this.name = name;
        this.description = description;
        this.skillIds = List.copyOf(skillIds);
        this.latitude = latitude;
        this.longitude = longitude;
        this.createdOn = createdOn;
        this.issuedAt = issuedAt;
        this.acceptsOnboarding = acceptsOnboarding;
        this.signature = signature;
    }

    /** What a hub puts on its card. */
    public record Content(String name, String description, List<Integer> skillIds, Double latitude,
                          Double longitude, LocalDate createdOn, boolean acceptsOnboarding, byte[] onboardingKey,
                          byte[] ringCommitment) {
    }

    /**
     * Issues a card signed by the hub key. Null if a field is out of bounds or
     * TinyCensor does not allow the name and description.
     */
    public static HubCard issue(Signer hubKey, Content c, CensorEngine censor, Instant now) {
        if (hubKey == null || c == null || !withinBounds(c.name(), c.description(), c.skillIds())
                || !screened(censor, c.name(), c.description()) || c.createdOn() == null
                || (c.acceptsOnboarding() && (c.onboardingKey() == null || c.onboardingKey().length != 32))
                || (c.ringCommitment() != null && c.ringCommitment().length != 32)) {
            return null;
        }
        Double lat = c.latitude() == null || c.longitude() == null ? null : round2(c.latitude());
        Double lon = lat == null ? null : round2(c.longitude());
        HubCard unsigned = new HubCard(hubKey.publicKey(), c.acceptsOnboarding() ? c.onboardingKey() : null,
                c.ringCommitment(), c.name().strip(), c.description() == null ? "" : c.description().strip(),
                c.skillIds(), lat, lon, c.createdOn(), now, c.acceptsOnboarding(), null);
        HubCard card = new HubCard(unsigned.issuerPublicKey, unsigned.onboardingKey, unsigned.ringCommitment,
                unsigned.name, unsigned.description, unsigned.skillIds, lat, lon, unsigned.createdOn, now,
                unsigned.acceptsOnboarding, hubKey.sign(unsigned.payload()));
        return card.encode().length <= MAX_ENCODED_BYTES ? card : null;
    }

    private static Double round2(double v) {
        return java.math.BigDecimal.valueOf(v).setScale(2, java.math.RoundingMode.HALF_EVEN).doubleValue();
    }

    private static boolean withinBounds(String name, String description, List<Integer> skillIds) {
        if (name == null || name.isBlank() || name.strip().codePointCount(0, name.strip().length()) > MAX_NAME_CHARS
                || name.strip().getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES) {
            return false;
        }
        String d = description == null ? "" : description.strip();
        if (d.codePointCount(0, d.length()) > MAX_DESCRIPTION_CHARS
                || d.getBytes(StandardCharsets.UTF_8).length > MAX_DESCRIPTION_BYTES) {
            return false;
        }
        if (skillIds == null || skillIds.size() > CardSkills.MAX_ON_CARD
                || skillIds.stream().anyMatch(id -> id == null || SkillTaxonomy.byId(id) == null)
                || new java.util.HashSet<>(skillIds).size() != skillIds.size()) {
            return false;
        }
        return true;
    }

    /** Name and description must both be allowed outright. Anything held for review is not shown to strangers. */
    static boolean screened(CensorEngine censor, String name, String description) {
        if (censor == null) {
            return false; // no censor, no card: fail closed
        }
        Verdict n = censor.assess(name, CensorEngine.Surface.HUB_PROFILE);
        if (n == null || n.getDecision() != CensorEngine.Decision.ALLOW) {
            return false;
        }
        if (description == null || description.isBlank()) {
            return true;
        }
        Verdict d = censor.assess(description, CensorEngine.Surface.HUB_PROFILE);
        return d != null && d.getDecision() == CensorEngine.Decision.ALLOW;
    }

    private byte[] payload() {
        Canonical c = Canonical.of("shalim.card.v1").bytes(issuerPublicKey).bytes(onboardingKey)
                .bytes(ringCommitment).string(name).string(description);
        skillIds.forEach(id -> c.u64(id));
        return c.string(latitude == null ? "-" : latitude + "," + longitude).u64(createdOn.toEpochDay())
                .instant(issuedAt).bool(acceptsOnboarding).encode();
    }

    // --- wire -------------------------------------------------------------

    public byte[] encode() {
        Wire.Writer w = Wire.writer().u8(CardGossip.KIND_CORE).u8(VERSION).fixed(issuerPublicKey, 32)
                .small(onboardingKey).small(ringCommitment).smallString(name).smallString(description)
                .u8(skillIds.size());
        skillIds.forEach(w::u8);
        w.bool(latitude != null);
        if (latitude != null) {
            w.u32(Math.round(latitude * 100) & 0xffffffffL).u32(Math.round(longitude * 100) & 0xffffffffL);
        }
        return w.u32(createdOn.toEpochDay()).instant(issuedAt).bool(acceptsOnboarding).small(signature).done();
    }

    /**
     * Decodes a card gossiped to this hub and checks its signature and
     * bounds. Null if anything is wrong, it was issued in the future, or this
     * hub's own TinyCensor does not allow its name or description. Staleness
     * is not a reason to refuse; see {@link #isStale}.
     */
    public static HubCard received(byte[] bytes, CensorEngine censor, Instant now) {
        HubCard card = decode(bytes, now);
        return card != null && screened(censor, card.name, card.description) ? card : null;
    }

    /**
     * Decodes a card a device got from its own hub's replica: signature and
     * bounds only, with no model run here. The hub that served it has already
     * screened it (stage 6: gossip runs between hubs, and only hubs screen),
     * so a device trusts its hub's screening and nothing else about the card.
     */
    public static HubCard receivedFromOwnHub(byte[] bytes, Instant now) {
        return decode(bytes, now);
    }

    /**
     * The issuer fingerprint a gossiped core card claims, read without
     * checking anything. Only for deciding who may offer it; the card itself
     * is verified when it is taken. Null if it is not a well-formed core card.
     */
    public static String claimedIssuer(byte[] item) {
        if (item == null || item.length < 34 || item.length > MAX_ENCODED_BYTES
                || (item[0] & 0xff) != CardGossip.KIND_CORE || (item[1] & 0xff) != VERSION) {
            return null;
        }
        return Fingerprints.signingKey(java.util.Arrays.copyOfRange(item, 2, 34));
    }

    private static HubCard decode(byte[] bytes, Instant now) {
        try {
            Wire.Reader r = Wire.reader(bytes);
            if (r.u8() != CardGossip.KIND_CORE || r.u8() != VERSION || bytes.length > MAX_ENCODED_BYTES) {
                return null;
            }
            byte[] pub = r.fixed(32);
            byte[] onboarding = r.small();
            byte[] commitment = r.small();
            String name = r.smallString();
            String description = r.smallString();
            int n = r.u8();
            if (n > CardSkills.MAX_ON_CARD) {
                return null;
            }
            List<Integer> skills = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                skills.add(r.u8());
            }
            Double lat = null;
            Double lon = null;
            if (r.bool()) {
                lat = ((int) r.u32()) / 100.0;
                lon = ((int) r.u32()) / 100.0;
                if (Math.abs(lat) > 90 || Math.abs(lon) > 180) {
                    return null;
                }
            }
            LocalDate created = LocalDate.ofEpochDay(r.u32());
            Instant issued = r.instant();
            boolean onboard = r.bool();
            byte[] sig = r.small();
            r.end();
            if (sig == null || issued == null || issued.isAfter(now.plus(FUTURE_SKEW))
                    || !withinBounds(name, description, skills)
                    || (onboard != (onboarding != null)) || (onboarding != null && onboarding.length != 32)
                    || (commitment != null && commitment.length != 32)) {
                return null;
            }
            HubCard card = new HubCard(pub, onboarding, commitment, name, description, skills, lat, lon, created,
                    issued, onboard, sig);
            return Ed25519.verify(pub, card.payload(), sig) ? card : null;
        } catch (Wire.WireException | IllegalArgumentException | java.time.DateTimeException e) {
            return null;
        }
    }

    // --- reading ----------------------------------------------------------

    public boolean isStale(Instant now) {
        return issuedAt.plus(STALE_AFTER).isBefore(now);
    }

    /** Whether it can appear in search at all: it has a map point. */
    public boolean isListed() {
        return latitude != null;
    }

    public double distanceMetres(double fromLatitude, double fromLongitude) {
        return latitude == null ? Double.POSITIVE_INFINITY
                : org.shalim.hub.HubLocation.haversineMetres(fromLatitude, fromLongitude, latitude, longitude);
    }

    /** Short code for posters and links: the first 16 hex digits of the hub key fingerprint. */
    public String posterCode() {
        return issuerKeyFingerprint.substring(0, 16);
    }

    public String getIssuerKeyFingerprint() {
        return issuerKeyFingerprint;
    }

    public byte[] getIssuerPublicKey() {
        return issuerPublicKey.clone();
    }

    public byte[] getOnboardingKey() {
        return onboardingKey == null ? null : onboardingKey.clone();
    }

    public byte[] getRingCommitment() {
        return ringCommitment == null ? null : ringCommitment.clone();
    }

    public String getName() {
        return name;
    }

    public String getDescription() {
        return description;
    }

    public List<Integer> getSkillIds() {
        return skillIds;
    }

    public Double getLatitude() {
        return latitude;
    }

    public Double getLongitude() {
        return longitude;
    }

    public LocalDate getCreatedOn() {
        return createdOn;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    public boolean acceptsOnboarding() {
        return acceptsOnboarding;
    }

    @Override
    public String toString() {
        return "HubCard[" + name + ", " + Bytes.hex(issuerPublicKey).substring(0, 8) + "]";
    }
}
