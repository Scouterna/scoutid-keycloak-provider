package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** What the chooser says about a signed out account: enough to tell it apart, no more. */
class ChooserPageTest {

    @Test
    void signedOutCardsWithTheSameNameShowOnlyTheEndOfTheMemberNumber() {
        AccountList list = new AccountList();
        var live = named("user-a", "9100001", "Fia");
        list.entries.add(new AccountList.Entry(live, List.of(Models.session("sa", live))));
        list.entries.add(new AccountList.Entry(named("user-b", "9100002", "Fia"), List.of()));
        list.entries.add(new AccountList.Entry(named("user-c", "9100003", "Disa"), List.of()));
        list.entries.add(new AccountList.Entry(named("user-d", "9100004", "Ola"), List.of()));
        list.entries.add(new AccountList.Entry(named("user-e", "9100005", "Ola"), List.of()));

        List<Map<String, Object>> cards = ChooserPage.cards(list.entries);

        // the live card shows the whole number; then: same name as it, a unique name, two signed out namesakes
        assertEquals(Arrays.asList(null, "002", null, "004", "005"), cards.stream().map(c -> c.get("memberNoSuffix")).toList());
        for (var card : cards.subList(1, cards.size())) assertFalse(card.containsKey("memberNo"), card.toString());
    }

    private static UserModel named(String id, String memberNo, String firstName) {
        return Models.user(id, memberNo + "@scoutnet", true, Map.of("scoutnet_member_no", List.of(memberNo),
            "firstName", List.of(firstName), "lastName", List.of("Fixtur")));
    }
}
