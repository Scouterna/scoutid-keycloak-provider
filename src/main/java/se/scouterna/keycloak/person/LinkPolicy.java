package se.scouterna.keycloak.person;

/**
 * THE place that says what a person session may do, by how the person proved who they are (D31).
 * Prototype default: both assurances may use existing links; creating a new guardian link needs an e-ID.
 */
public final class LinkPolicy {

    private LinkPolicy() {}

    public enum Assurance {
        /** Logged in with an e-ID (verified personnummer from BankID or Freja). */
        EID("eid"),
        /** Logged in with the Scoutnet password of the person's own account (D31). */
        SCOUTNET_PASSWORD("scoutnet-password");

        private final String id;

        Assurance(String id) { this.id = id; }

        public String id() { return id; }

        /** @return the assurance with this id, or the weakest one for anything unknown. */
        public static Assurance fromId(String id) {
            for (Assurance a : values()) if (a.id.equals(id)) return a;
            return SCOUTNET_PASSWORD;
        }
    }

    /** May a person session with this assurance open a member session through an existing link? */
    public static boolean mayUseLink(Assurance assurance, Link.Type type) {
        return true;
    }

    /** May a person session with this assurance create a new guardian link ("Lägg till barn")? */
    public static boolean mayCreateGuardianLink(Assurance assurance) {
        return assurance == Assurance.EID;
    }
}
