package se.scouterna.keycloak.chooser;

/**
 * User session notes written by ScoutID. The protocol mapper ({@code ScoutidDelegationMapper}) turns them into
 * the {@code scoutid_relation} and {@code act} token claims.
 */
public final class SessionNotes {

    private SessionNotes() {}

    /** How the session was authenticated, an {@link AuthMethod#id()}. */
    public static final String AUTH_METHOD = "scoutid_auth_method";
    /** Linked sessions: user id of the person who opened it. Becomes {@code act.sub}. */
    public static final String DELEGATED_BY = "delegated_by";
    /** Linked sessions: id of the person session that opened it. The linked session never outlives that one. */
    public static final String PERSON_SESSION = "scoutid_person_session";
    /** Set when the account's stored Scoutnet token was rejected: the chooser then shows "reconnect" without asking Scoutnet again. */
    public static final String RECONNECT = "scoutid_reconnect";
    /** Person and linked sessions: how the person proved who they are ({@code Assurance#id()}). */
    public static final String ASSURANCE = "scoutid_assurance";
}
