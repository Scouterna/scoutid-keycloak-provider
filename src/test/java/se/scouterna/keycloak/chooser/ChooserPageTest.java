package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Pins the page contract with the theme (src/login/multiAccount.ts): phase 1 has no guardian accounts to describe. */
class ChooserPageTest {

    @Test
    void cardsCarryOnlyTheFieldsOfTheContract() {
        var a = Models.user("user-a", "9100001@scoutnet", true, Map.of("scoutnet_member_no", List.of("9100001"),
            "firstName", List.of("Fia"), "lastName", List.of("Fixtur"), "primary_group_name", List.of("Testkåren Alfa")));
        var b = Models.user("user-b", "9100002@scoutnet", true, Map.of("scoutnet_member_no", List.of("9100002"),
            "primary_group_name", List.of("Testkåren Alfa")));
        AccountList list = new AccountList();
        list.entries.add(new AccountList.Entry(a, List.of(Models.session("sa", a))));
        list.entries.add(new AccountList.Entry(b, List.of()));

        List<Map<String, Object>> cards = ChooserPage.cards(list.entries);

        assertEquals(Set.of("key", "displayName", "memberNo", "primaryGroup", "expired"), cards.get(0).keySet());
        assertEquals(Set.of("key", "displayName", "expired"), cards.get(1).keySet(), "a signed out card shows the name only");
        assertEquals("Fia Fixtur", cards.get(0).get("displayName"));
        assertEquals(false, cards.get(0).get("expired"));
        assertEquals(true, cards.get(1).get("expired"));
        assertEquals("user-a", cards.get(0).get("key"));
    }

    @Test
    void signedOutCardsWithTheSameNameShowTheEndOfTheMemberNumber() {
        AccountList list = new AccountList();
        var live = named("user-a", "9100001", "Fia");
        list.entries.add(new AccountList.Entry(live, List.of(Models.session("sa", live))));
        list.entries.add(new AccountList.Entry(named("user-b", "9100002", "Fia"), List.of()));
        list.entries.add(new AccountList.Entry(named("user-c", "9100003", "Disa"), List.of()));

        List<Map<String, Object>> cards = ChooserPage.cards(list.entries);

        assertFalse(cards.get(0).containsKey("memberNoSuffix"), "a live card already shows the whole member number");
        assertEquals("002", cards.get(1).get("memberNoSuffix"), "the same name as a live card");
        assertEquals(Set.of("key", "displayName", "expired", "memberNoSuffix"), cards.get(1).keySet());
        assertEquals(Set.of("key", "displayName", "expired"), cards.get(2).keySet(), "a unique name: the name only");
    }

    @Test
    void twoSignedOutCardsWithTheSameNameBothShowIt() {
        AccountList list = new AccountList();
        list.entries.add(new AccountList.Entry(named("user-a", "9100001", "Fia"), List.of()));
        list.entries.add(new AccountList.Entry(named("user-b", "9100002", "Fia"), List.of()));

        assertEquals(List.of("001", "002"),
            ChooserPage.cards(list.entries).stream().map(c -> c.get("memberNoSuffix")).toList());
    }

    private static UserModel named(String id, String memberNo, String firstName) {
        return Models.user(id, memberNo + "@scoutnet", true, Map.of("scoutnet_member_no", List.of(memberNo),
            "firstName", List.of(firstName), "lastName", List.of("Fixtur")));
    }

    @Test
    void theConsentPageGetsTheNameAndMemberNumberOfTheConsentingAccount() {
        assertEquals(Map.of("displayName", "Fia Fixtur", "memberNo", "9100001"), ScoutidLoginFormsProvider.account(Models.member("user-a", "9100001")));
        var bare = Models.user("u", "9100009@scoutnet", true, Map.of());
        assertEquals(Map.of("displayName", "9100009@scoutnet"), ScoutidLoginFormsProvider.account(bare), "no name: the username, no member number");
    }
}
