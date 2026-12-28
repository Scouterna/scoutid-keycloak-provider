package se.scouterna.keycloak.client;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;
import se.scouterna.keycloak.client.dto.AuthResult;
import se.scouterna.keycloak.client.dto.AuthResponse;
import se.scouterna.keycloak.client.dto.ErrorResponse;
import se.scouterna.keycloak.client.dto.Profile;
import se.scouterna.keycloak.client.dto.Roles;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public class ScoutnetClient {

    private static final Logger log = Logger.getLogger(ScoutnetClient.class);
    private static final String SCOUTNET_BASE_URL = System.getenv().getOrDefault("SCOUTNET_BASE_URL", "https://scoutnet.se");
    private static final String AUTH_URL = SCOUTNET_BASE_URL + "/api/authenticate";
    private static final String PROFILE_URL = SCOUTNET_BASE_URL + "/api/get/profile";
    private static final String ROLES_URL = SCOUTNET_BASE_URL + "/api/get/user_roles";
    
    // Shared HttpClient (HTTP/2 with multiplexing)
    private static final HttpClient SHARED_HTTP_CLIENT = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .executor(java.util.concurrent.ForkJoinPool.commonPool())
        .version(HttpClient.Version.HTTP_2)
        .build();

    private static final ObjectMapper SHARED_OBJECT_MAPPER = new ObjectMapper()
        .configure(DeserializationFeature.ACCEPT_EMPTY_ARRAY_AS_NULL_OBJECT, true);

    private static final Duration LOGIN_TIMEOUT = Duration.ofSeconds(10);

    // Scoutnet ties a token to the User-Agent that asked for it (another one gets 401), and a login without an app_id
    // revokes the member's earlier tokens of the same User-Agent. So: fixed names, not the JDK's (which changes with
    // every Java update), and another one for the short-lived logins than for the stored, persistent tokens.
    static final String PERSISTENT_USER_AGENT = "ScoutID-Keycloak";
    static final String LOGIN_USER_AGENT = "ScoutID-Keycloak-login";

    /**
     * The User-Agent of a token that {@code authenticate} just returned: a persistent one names its app_id in the JWT
     * payload.
     */
    static String loginUserAgent(String token) {
        try {
            String payload = token.split("\\.")[1];
            boolean shortLived = SHARED_OBJECT_MAPPER.readTree(Base64.getUrlDecoder().decode(payload))
                .path("app_id").isNull();
            return shortLived ? LOGIN_USER_AGENT : PERSISTENT_USER_AGENT;
        } catch (Exception e) {
            return PERSISTENT_USER_AGENT;
        }
    }

    /**
     * Sends a request and waits at most {@code timeout} for the whole answer, body included.
     * (The request's own timeout only covers the time until the response headers.)
     */
    static HttpResponse<String> send(HttpRequest request, Duration timeout) throws IOException, InterruptedException {
        CompletableFuture<HttpResponse<String>> response =
            SHARED_HTTP_CLIENT.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        try {
            return response.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            response.cancel(true); // aborts the exchange
            throw new HttpTimeoutException("no complete answer within " + timeout.toMillis() + " ms");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof IOException cause) throw cause;
            throw new IOException(e.getCause());
        }
    }

    /** Scoutnet's answer to a request made with a token. */
    public record Reply(int status, String contentType, String body) {
        static final Reply NO_ANSWER = new Reply(0, null, null);

        public boolean ok() { return status == 200; }

        /** Scoutnet's {@code err} when it has no token to judge: none, an empty one or another scheme. */
        private static final String NO_TOKEN_RECEIVED = "Valid token required for this URI";

        /**
         * Whether Scoutnet says that the token it received is dead: 401 with its error body, {@code {"err":"..."}} as
         * JSON. A 401 without it (a proxy, an HTML page) says nothing about the token, and nor does
         * {@link #tokenNotReceived}. Any other reason counts, as Scoutnet's wording for dead tokens may vary.
         */
        public boolean tokenRefused() {
            String error = scoutnetError();
            return error != null && !error.equals(NO_TOKEN_RECEIVED);
        }

        /** Scoutnet says it got no token. One was sent, so something on the way stripped it. */
        public boolean tokenNotReceived() {
            return NO_TOKEN_RECEIVED.equals(scoutnetError());
        }

        /** The {@code err} of a 401 in Scoutnet's JSON form, or null. */
        private String scoutnetError() {
            if (status != 401 || body == null || contentType == null
                    || !contentType.split(";")[0].strip().equalsIgnoreCase("application/json")) {
                return null;
            }
            try {
                return SHARED_OBJECT_MAPPER.readTree(body).path("err").textValue();
            } catch (IOException e) {
                return null;
            }
        }

        public String bodyIfOk() { return ok() ? body : null; }
    }

    public ScoutnetClient() {
        // No instance variables needed - everything is static
    }

    private String getErrorType(int statusCode) {
        return switch (statusCode) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 429 -> "Rate Limited";
            case 500 -> "Internal Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "HTTP " + statusCode;
        };
    }

    private String tryParseErrorResponse(String responseBody) {
        if (responseBody == null || responseBody.trim().isEmpty()) {
            return "No error details";
        }
        
        try {
            ErrorResponse errorResponse = SHARED_OBJECT_MAPPER.readValue(responseBody, ErrorResponse.class);
            return errorResponse.getSafeErrorMessage();
        } catch (Exception e) {
            // If we can't parse as ErrorResponse, return a safe truncated version
            return responseBody.length() > 50 ? responseBody.substring(0, 50) + "..." : responseBody;
        }
    }

    public AuthResult authenticate(String username, String password, String logUsername, String correlationId) {
        return authenticate(username, password, logUsername, null, null, null, correlationId);
    }

    public AuthResult authenticate(String username, String password, String logUsername, String appId, String appName, String deviceName, String correlationId) {
        try {
            Map<String, String> payload = new HashMap<>();
            payload.put("username", username);
            payload.put("password", password);
            if (appId != null) payload.put("app_id", appId);
            if (appName != null) payload.put("app_name", appName);
            if (deviceName != null) payload.put("device_name", deviceName);

            String jsonPayload = SHARED_OBJECT_MAPPER.writeValueAsString(payload);
            
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(AUTH_URL))
                .header("User-Agent", appId == null ? LOGIN_USER_AGENT : PERSISTENT_USER_AGENT)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                .build();

            HttpResponse<String> response = send(request, LOGIN_TIMEOUT);
            
            if (response.statusCode() == 200) {
                AuthResponse authResponse = SHARED_OBJECT_MAPPER.readValue(response.body(), AuthResponse.class);
                return authResponse != null ? AuthResult.success(authResponse)
                    : AuthResult.failure(AuthResult.AuthError.SERVICE_UNAVAILABLE);
            } else {
                String errorType = getErrorType(response.statusCode());
                String errorDetail = tryParseErrorResponse(response.body());
                log.debugf("[%s] Scoutnet authentication failed for user %s. Status: %d, Error: %s, Detail: %s", 
                    correlationId, logUsername, response.statusCode(), errorType, errorDetail);
                
                AuthResult.AuthError authError = switch (response.statusCode()) {
                    case 401, 403 -> AuthResult.AuthError.INVALID_CREDENTIALS;
                    default -> AuthResult.AuthError.SERVICE_UNAVAILABLE;
                };
                return AuthResult.failure(authError);
            }
        } catch (HttpTimeoutException e) {
            log.errorf("[%s] Scoutnet API timeout during authentication for user %s: %s", correlationId, logUsername, e.getMessage());
            return AuthResult.failure(AuthResult.AuthError.SERVICE_UNAVAILABLE);
        } catch (java.net.ConnectException e) {
            log.errorf("[%s] Cannot connect to Scoutnet API for user %s: %s", correlationId, logUsername, e.getMessage());
            return AuthResult.failure(AuthResult.AuthError.SERVICE_UNAVAILABLE);
        } catch (Exception e) {
            log.errorf("[%s] Unexpected error during Scoutnet authentication for user %s: %s", correlationId, logUsername, e.getClass().getSimpleName());
            return AuthResult.failure(AuthResult.AuthError.SERVICE_UNAVAILABLE);
        }
    }

    /**
     * Fetches the detailed user profile using the authentication token.
     *
     * @param token The bearer token from a successful authentication.
     * @return A Profile object, or null if the request fails.
     */
    public Profile getProfile(String token, String correlationId) {
        String profileJson = getProfileJson(token, correlationId);
        if (profileJson == null) return null;
        
        try {
            return SHARED_OBJECT_MAPPER.readValue(profileJson, Profile.class);
        } catch (Exception e) {
            log.errorf("[%s] Failed to parse profile JSON: %s", correlationId, e.getClass().getSimpleName());
            return null;
        }
    }
    
    /**
     * Fetches the raw profile JSON for hashing purposes, with the token of a login just made.
     */
    public String getProfileJson(String token, String correlationId) {
        return call("profile fetch", PROFILE_URL, token, loginUserAgent(token), LOGIN_TIMEOUT, correlationId).bodyIfOk();
    }

    /** With a stored token. */
    public Reply profile(String token, Duration timeout, String correlationId) {
        return call("profile fetch", PROFILE_URL, token, PERSISTENT_USER_AGENT, timeout, correlationId);
    }

    /**
     * Fetches the raw roles JSON structure from the API.
     * This structure will be parsed into a flattened list of roles later.
     */
    public Roles getRoles(String token, String correlationId) {
        String rolesJson = getRolesJson(token, correlationId);
        if (rolesJson == null) return null;
        
        try {
            return SHARED_OBJECT_MAPPER.readValue(rolesJson, Roles.class);
        } catch (Exception e) {
            log.errorf("[%s] Failed to parse roles JSON: %s", correlationId, e.getClass().getSimpleName());
            return null;
        }
    }
    
    /**
     * Fetches the raw roles JSON for hashing purposes, with the token of a login just made.
     */
    public String getRolesJson(String token, String correlationId) {
        return call("roles fetch", ROLES_URL, token, loginUserAgent(token), LOGIN_TIMEOUT, correlationId).bodyIfOk();
    }

    /** With a stored token. */
    public Reply roles(String token, Duration timeout, String correlationId) {
        return call("roles fetch", ROLES_URL, token, PERSISTENT_USER_AGENT, timeout, correlationId);
    }

    /** A request authorised by a Scoutnet token. Never throws; no answer at all gives status 0. */
    private Reply call(String what, String url, String token, String userAgent, Duration timeout, String correlationId) {
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Authorization", "Bearer " + token)
                .header("User-Agent", userAgent)
                .header("Accept", "application/json");

            HttpResponse<String> response = send(request.build(), timeout);

            if (response.statusCode() != 200) {
                log.warnf("[%s] Scoutnet %s failed. Status: %d, Error: %s, Detail: %s", correlationId, what,
                    response.statusCode(), getErrorType(response.statusCode()), tryParseErrorResponse(response.body()));
            }
            Reply reply = new Reply(response.statusCode(),
                response.headers().firstValue("Content-Type").orElse(null), response.body());
            if (reply.tokenNotReceived()) {
                log.warnf("[%s] Scoutnet got no token for the %s although one was sent: something on the way, such as a "
                    + "proxy, strips the Authorization header. A stored token is kept.", correlationId, what);
            }
            return reply;
        } catch (HttpTimeoutException e) {
            log.errorf("[%s] Scoutnet API timeout during %s: %s", correlationId, what, e.getMessage());
        } catch (java.net.ConnectException e) {
            log.errorf("[%s] Cannot connect to Scoutnet API for %s: %s", correlationId, what, e.getMessage());
        } catch (Exception e) {
            log.errorf("[%s] Unexpected error during Scoutnet %s: %s", correlationId, what, e.getClass().getSimpleName());
        }
        return Reply.NO_ANSWER;
    }
}
