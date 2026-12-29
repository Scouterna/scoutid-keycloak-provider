package se.scouterna.keycloak.client.dto;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ProfileTest {

    /** first.last is the local part of group email addresses. */
    @Test
    void firstLast() {
        record Row(String first, String last, String expected) {}
        for (Row row : List.of(
                new Row("Müller", "Øresund", "muller.oresund"),
                new Row("Nguyễn", "Phạm", "nguyen.pham"),
                new Row("Çağlar", "Şahin", "caglar.sahin"),
                new Row("Jean-Pierre", "Van Der Berg", "jean-pierre.van.der.berg"),
                new Row(null, "Doe", null),
                new Row("John", null, null),
                new Row("", "Doe", ".doe"),
                new Row("   ", "Doe", ".doe"),
                new Row("Jean.-Pierre", "Test", "jean-pierre.test"),
                new Row("John@#$%", "Test", "john.test"),
                new Row("John2", "Test", "john2.test"))) {
            Profile profile = new Profile();
            profile.setFirstName(row.first());
            profile.setLastName(row.last());
            assertEquals(row.expected(), profile.getFirstLast(), row.toString());
        }
    }
}
