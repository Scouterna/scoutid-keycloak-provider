package se.scouterna.keycloak.person;

import java.util.Arrays;
import java.util.Locale;

/**
 * THE place that says what a person session may do, by how the person proved who they are.
 *
 * D31 (decided): both assurances may use the person's existing links, guardian links included. Only creating a new
 * guardian link needs an e-ID. So there is nothing to ask for using a link; if that ever changes, add the check here
 * and call it where a linked session is opened and checked ({@code LinkedSessions}).
 */
public final class LinkPolicy {

    private LinkPolicy() {}

    public enum Assurance {
        /** Logged in with an e-ID (verified personnummer from BankID or Freja). */
        EID,
        /** Logged in with the Scoutnet password of the person's own account (D31). */
        SCOUTNET_PASSWORD;

        /** The value in the session note: the lower-case name with dashes. */
        public String id() {
            return name().toLowerCase(Locale.ROOT).replace('_', '-');
        }

        /** @return the assurance with this id, or the weakest one for anything unknown. */
        public static Assurance fromId(String id) {
            return Arrays.stream(values()).filter(a -> a.id().equals(id)).findFirst().orElse(SCOUTNET_PASSWORD);
        }
    }

    /** May a person session with this assurance create a new guardian link ("Lägg till barn")? */
    public static boolean mayCreateGuardianLink(Assurance assurance) {
        return assurance == Assurance.EID;
    }
}
