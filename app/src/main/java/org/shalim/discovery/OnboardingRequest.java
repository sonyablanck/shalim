package org.shalim.discovery;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import org.shalim.crypto.Bytes;
import org.shalim.crypto.Canonical;
import org.shalim.crypto.EncryptionKeyPair;
import org.shalim.crypto.SealedBox;
import org.shalim.transport.Wire;

/**
 * Asking a hub's admins for an onboarding meeting, from its card (decided 10
 * December 2026), and their answer.
 *
 * <p>The street address is never on the card. A prospective member sends a
 * short request sealed to the card's onboarding key, from a one-time key made
 * for this request alone, so the hub learns nothing about who is asking until
 * they meet. If an admin accepts, the reply — where and when to meet — is
 * sealed to that one-time key, so only the person who asked can read it. An
 * admin can name a different place each time, such as a café nearby, and
 * the address is never handed out in bulk. Declining is silent, as
 * everywhere else.
 *
 * <p>What this does not stop: a determined individual who asks, is accepted
 * and turns up. In-person onboarding needs a place to meet; the admin's
 * judgement about whom to accept is the only control on that.
 *
 * <p>How the sealed bytes travel (store-and-forward gossip, or a sync
 * delivery when the requester is in range) is the transport's concern.
 * Requests and replies are tagged so a device can pick out its own reply
 * without anyone else learning which request it answers.
 */
public final class OnboardingRequest {

    public static final int MAX_MESSAGE_CHARS = 150;
    public static final int MAX_REPLY_CHARS = 200;
    public static final Duration EXPIRES_AFTER = Duration.ofDays(14);

    private OnboardingRequest() {
    }

    /** The requester's side of one request: the one-time key and the sealed bytes to send. */
    public record Outgoing(EncryptionKeyPair oneTimeKey, String replyTag, byte[] sealed) {
    }

    /** What an admin sees once the hub has opened and screened a request. */
    public record Incoming(String requestId, String message, byte[] replyKey, String replyTag, Instant sentAt) {
        public Incoming {
            replyKey = replyKey.clone();
        }

        @Override
        public byte[] replyKey() {
            return replyKey.clone();
        }
    }

    /** What the requester reads from an accepted reply. */
    public record Reply(String placeAndTime, Instant sentAt) {
    }

    /** Builds a request to the hub on {@code card}. Null if the card takes none or the message is too long. */
    public static Outgoing compose(HubCard card, String message, Instant now) {
        if (card == null || !card.acceptsOnboarding() || message == null || message.isBlank()
                || message.strip().codePointCount(0, message.strip().length()) > MAX_MESSAGE_CHARS) {
            return null;
        }
        EncryptionKeyPair oneTime = EncryptionKeyPair.generate();
        String tag = Bytes.randomId();
        byte[] body = Wire.writer().fixed(oneTime.publicKey(), 32).smallString(tag).instant(now)
                .bytes(message.strip().getBytes(StandardCharsets.UTF_8)).done();
        byte[] sealed = SealedBox.seal(card.getOnboardingKey(), body, ad("request", card.getIssuerKeyFingerprint()));
        return new Outgoing(oneTime, tag, sealed);
    }

    /** The hub's side: opens a request sealed to its onboarding key. Null if not for it or malformed. */
    public static Incoming open(EncryptionKeyPair onboardingKey, String hubKeyFingerprint, byte[] sealed,
                                Instant now) {
        try {
            byte[] body = SealedBox.open(onboardingKey, sealed, ad("request", hubKeyFingerprint));
            Wire.Reader r = Wire.reader(body);
            byte[] replyKey = r.fixed(32);
            String tag = r.smallString();
            Instant sentAt = r.instant();
            String message = new String(r.bytes(1024), StandardCharsets.UTF_8);
            r.end();
            if (tag == null || sentAt == null || sentAt.plus(EXPIRES_AFTER).isBefore(now)
                    || message.codePointCount(0, message.length()) > MAX_MESSAGE_CHARS) {
                return null;
            }
            return new Incoming(Canonical.of("shalim.onboard.id").bytes(sealed).digestHex(), message, replyKey,
                    tag, sentAt);
        } catch (RuntimeException e) {
            return null; // not ours, tampered or malformed: silently dropped
        }
    }

    /** An admin's acceptance, sealed to the requester's one-time key. Null if the text is too long. */
    public static byte[] accept(Incoming request, String placeAndTime, String hubKeyFingerprint, Instant now) {
        if (request == null || placeAndTime == null || placeAndTime.isBlank()
                || placeAndTime.strip().codePointCount(0, placeAndTime.strip().length()) > MAX_REPLY_CHARS) {
            return null;
        }
        byte[] body = Wire.writer().instant(now).bytes(placeAndTime.strip().getBytes(StandardCharsets.UTF_8)).done();
        return Wire.writer().smallString(request.replyTag())
                .bytes(SealedBox.seal(request.replyKey(), body, ad("reply", hubKeyFingerprint + request.replyTag())))
                .done();
    }

    /** The requester's side: reads a reply meant for this request. Null if it is someone else's. */
    public static Reply read(Outgoing mine, String hubKeyFingerprint, byte[] reply) {
        try {
            Wire.Reader r = Wire.reader(reply);
            String tag = r.smallString();
            byte[] sealed = r.bytes(4096);
            r.end();
            if (!mine.replyTag().equals(tag)) {
                return null;
            }
            Wire.Reader b = Wire.reader(SealedBox.open(mine.oneTimeKey(), sealed, ad("reply", hubKeyFingerprint + tag)));
            Instant at = b.instant();
            String text = new String(b.bytes(1024), StandardCharsets.UTF_8);
            b.end();
            return new Reply(text, at);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static byte[] ad(String what, String hub) {
        return Canonical.of("shalim.onboard." + what + ".v1").string(hub).digest();
    }
}
