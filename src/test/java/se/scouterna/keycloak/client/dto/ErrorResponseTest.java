package se.scouterna.keycloak.client.dto;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ErrorResponseTest {

    @Test
    void theReasonIsErrThenMessageThenErrorAndNeverLong() throws Exception {
        record Row(String json, String reason) {}
        for (Row row : List.of(
                new Row("{\"err\":\"from err\",\"message\":\"from message\",\"error\":\"from error\"}", "from err"),
                new Row("{\"message\":\"from message\",\"error\":\"from error\"}", "from message"),
                new Row("{\"err\":\" \",\"error\":\"from error\"}", "from error"),
                new Row("{}", "Unknown error"),
                new Row("{\"other\":\"x\"}", "Unknown error"),
                new Row("{\"err\":\"" + "x".repeat(150) + "\"}", "x".repeat(100) + "..."))) {
            assertEquals(row.reason(), new ObjectMapper().readValue(row.json(), ErrorResponse.class).getSafeErrorMessage(), row.json());
        }
    }
}
