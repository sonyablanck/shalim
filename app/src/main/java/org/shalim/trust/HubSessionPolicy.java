package org.shalim.trust;

import org.shalim.transport.Transport;

/**
 * Which hub keys a hub instance lets open a session (question 32, decided 10
 * December 2026). Hand {@link #admits} to {@code SyncService.authorisingBy}.
 *
 * <ul>
 *   <li>Its own key (replicas): always.</li>
 *   <li>A hub it already has a link with, either way: over any transport the
 *       call can use.</li>
 *   <li>Any other hub: only over Wi-Fi, which for a hub instance is its own
 *       premises' network. A link request comes from an admin who has joined
 *       this hub as a member and is physically there, so nothing is lost by
 *       refusing strangers on every other transport, and a hub is not
 *       callable by anyone in radio range.</li>
 * </ul>
 */
public final class HubSessionPolicy {

    private final String ownKeyFingerprint;
    private final WebOfTrust web;

    public HubSessionPolicy(String ownKeyFingerprint, WebOfTrust web) {
        this.ownKeyFingerprint = ownKeyFingerprint;
        this.web = web;
    }

    public boolean admits(String remoteKeyFingerprint, Transport.Kind via) {
        if (remoteKeyFingerprint == null || via == null) {
            return false;
        }
        if (remoteKeyFingerprint.equals(ownKeyFingerprint)) {
            return true;
        }
        if (web.outboundTo(remoteKeyFingerprint) != null || web.inboundFrom(remoteKeyFingerprint) != null) {
            return true;
        }
        return via == Transport.Kind.WIFI;
    }
}
