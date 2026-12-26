package se.scouterna.keycloak.chooser;

/** The two login methods a service can choose (design doc, "Two login methods"). */
public enum ChooserMode {
    SELF_ONLY("self_only"),
    ACCOUNT_CHOOSER("account_chooser");

    private final String id;

    ChooserMode(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public static ChooserMode fromId(String id) {
        for (ChooserMode m : values()) {
            if (m.id.equals(id)) return m;
        }
        return SELF_ONLY; // safest default
    }
}
