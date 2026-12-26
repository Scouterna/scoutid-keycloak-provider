package se.scouterna.keycloak.client.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** One entry of the answer of Scoutnet's planned link endpoint (not part of today's API, D14). */
@JsonIgnoreProperties(ignoreUnknown = true)
public class LinkedAccount {
    @JsonProperty("member_no")
    public int memberNo;
    /** "self" or "guardian". */
    @JsonProperty("relation")
    public String relation;
    @JsonProperty("first_name")
    public String firstName;
    @JsonProperty("last_name")
    public String lastName;
    @JsonProperty("email")
    public String email;
}
