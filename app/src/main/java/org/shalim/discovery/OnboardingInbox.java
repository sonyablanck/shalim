package org.shalim.discovery;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.shalim.crypto.EncryptionKeyPair;
import org.shalim.ml.CensorEngine;
import org.shalim.ml.Verdict;
import org.shalim.store.EncryptedStore;

/**
 * A hub's queue of onboarding-meeting requests, for its admins.
 *
 * <p>Every request is screened by the hub's TinyCensor at
 * {@code MEETING_REQUEST}, the strictest surface, before any admin sees it;
 * anything not allowed outright is dropped unseen, as for member meeting
 * requests. At most {@link #MAX_PENDING} wait; past that, new ones are
 * dropped, so the queue cannot be flooded into uselessness. Requests expire
 * after two weeks.
 *
 * <p>The onboarding key is the hub's own, separate from its signing and
 * replay keys, kept in the encrypted store, and on the card.
 */
public final class OnboardingInbox {

    public static final int MAX_PENDING = 50;

    private final EncryptionKeyPair key;
    private final String hubKeyFingerprint;
    private final CensorEngine censor;
    private final Map<String, OnboardingRequest.Incoming> pending = new LinkedHashMap<>();

    public OnboardingInbox(EncryptionKeyPair key, String hubKeyFingerprint, CensorEngine censor) {
        this.key = key;
        this.hubKeyFingerprint = hubKeyFingerprint;
        this.censor = censor;
    }

    /** Loads the stored key for this hub, making and storing one the first time. */
    public static EncryptionKeyPair loadOrCreateKey(EncryptedStore store, String hubId) {
        String name = "onboarding-" + hubId;
        byte[] held = store.get(name).orElse(null);
        if (held != null) {
            return EncryptionKeyPair.fromPrivate(held);
        }
        EncryptionKeyPair k = EncryptionKeyPair.generate();
        byte[] priv = k.exportPrivateForStorage();
        store.put(name, priv);
        org.shalim.crypto.Bytes.wipe(priv);
        return k;
    }

    public byte[] publicKey() {
        return key.publicKey();
    }

    /** Takes a sealed request. True if it opened, passed screening and was queued. */
    public synchronized boolean receive(byte[] sealed, Instant now) {
        expire(now);
        if (pending.size() >= MAX_PENDING) {
            return false;
        }
        OnboardingRequest.Incoming in = OnboardingRequest.open(key, hubKeyFingerprint, sealed, now);
        if (in == null || pending.containsKey(in.requestId())) {
            return false;
        }
        Verdict v = censor == null ? null : censor.assess(in.message(), CensorEngine.Surface.MEETING_REQUEST);
        if (v == null || v.getDecision() != CensorEngine.Decision.ALLOW) {
            return false;
        }
        pending.put(in.requestId(), in);
        return true;
    }

    public synchronized List<OnboardingRequest.Incoming> pending(Instant now) {
        expire(now);
        return new ArrayList<>(pending.values());
    }

    /** An admin accepts: returns the sealed reply to send. The request leaves the queue. */
    public synchronized byte[] accept(String requestId, String placeAndTime, Instant now) {
        OnboardingRequest.Incoming in = pending.get(requestId);
        byte[] reply = OnboardingRequest.accept(in, placeAndTime, hubKeyFingerprint, now);
        if (reply != null) {
            pending.remove(requestId);
        }
        return reply;
    }

    /** An admin declines. Nothing is sent. */
    public synchronized boolean decline(String requestId) {
        return pending.remove(requestId) != null;
    }

    private void expire(Instant now) {
        pending.values().removeIf(r -> r.sentAt().plus(OnboardingRequest.EXPIRES_AFTER).isBefore(now));
    }
}
