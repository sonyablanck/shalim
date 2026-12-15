package org.shalim.transport;

/**
 * First byte of every frame. Values are wire format: never renumber.
 *
 * <p>Outer types travel in the clear and are each safe to show an observer:
 * a handshake, a claim query, a rolling beacon. Everything else, cards
 * included since 15 December 2026, travels inside {@link #SEALED}, encrypted
 * to one authenticated session.
 */
public final class MessageType {

    private MessageType() {
    }

    // --- outer, in the clear ---------------------------------------------
    public static final int HANDSHAKE_1 = 0x01;
    public static final int HANDSHAKE_2 = 0x02;
    public static final int HANDSHAKE_3 = 0x03;
    public static final int SEALED = 0x04;
    public static final int CLAIM_QUERY = 0x10;
    public static final int CLAIM_ANSWER = 0x11;
    public static final int BEACON = 0x20;
    /**
     * Retired on 15 December 2026: cards no longer travel as unauthenticated
     * broadcasts (see {@link #CARD_ITEM}). Receivers drop this type. Never
     * renumber and never reuse the value.
     */
    public static final int CARD = 0x21;

    // --- inner, inside SEALED --------------------------------------------
    public static final int HELLO = 0x40;
    public static final int LOG_ENTRIES = 0x41;
    public static final int DONE = 0x42;
    public static final int DELIVERY = 0x43;
    /** Hub-to-hub request inside a session: authentication and bond exchange (stage 5a). */
    public static final int PEER_CALL = 0x44;
    public static final int PEER_REPLY = 0x45;
    /**
     * One gossiped card or verification proof, hub to hub (15 December 2026).
     * Only a session the receiving hub has let in can carry it, and the
     * receiving hub's gossip policy decides whether this sender may offer
     * this item.
     */
    public static final int CARD_ITEM = 0x46;
}
