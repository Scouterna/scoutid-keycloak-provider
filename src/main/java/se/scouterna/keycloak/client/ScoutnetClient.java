package se.scouterna.keycloak.client;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;
import se.scouterna.keycloak.client.dto.AuthResult;
import se.scouterna.keycloak.client.dto.AuthResponse;
import se.scouterna.keycloak.client.dto.ErrorResponse;
import se.scouterna.keycloak.client.dto.LinkedAccount;
import se.scouterna.keycloak.client.dto.Profile;
import se.scouterna.keycloak.client.dto.Roles;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class ScoutnetClient {

    private static final Logger log = Logger.getLogger(ScoutnetClient.class);
    private static final String SCOUTNET_BASE_URL = System.getenv().getOrDefault("SCOUTNET_BASE_URL", "https://scoutnet.se");
    private static final String AUTH_URL = SCOUTNET_BASE_URL + "/api/authenticate";
    private static final String REFRESH_TOKEN_URL = SCOUTNET_BASE_URL + "/api/refresh_token";
    private static final String PROFILE_URL = SCOUTNET_BASE_URL + "/api/get/profile";
    private static final String ROLES_URL = SCOUTNET_BASE_URL + "/api/get/user_roles";
    private static final String LINK_ACCOUNTS_URL = SCOUTNET_BASE_URL + "/api/ext/link/accounts";
    
    // Shared HttpClient (HTTP/2 with multiplexing)
    private static final HttpClient SHARED_HTTP_CLIENT = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .executor(java.util.concurrent.ForkJoinPool.commonPool())
        .version(HttpClient.Version.HTTP_2)
        .build();

    private static final ObjectMapper SHARED_OBJECT_MAPPER = new ObjectMapper()
        .configure(DeserializationFeature.ACCEPT_EMPTY_ARRAY_AS_NULL_OBJECT, true);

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
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                .build();

            HttpResponse<String> response = SHARED_HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
            
            if (response.statusCode() == 200) {
                AuthResponse authResponse = SHARED_OBJECT_MAPPER.readValue(response.body(), AuthResponse.class);
                return AuthResult.success(authResponse);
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
        } catch (java.net.http.HttpTimeoutException e) {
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
     * Fetches the raw profile JSON for hashing purposes.
     */
    public String getProfileJson(String token, String correlationId) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(PROFILE_URL))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

            HttpResponse<String> response = SHARED_HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
            
            if (response.statusCode() != 200) {
                String errorType = getErrorType(response.statusCode());
                String errorDetail = tryParseErrorResponse(response.body());
                log.warnf("[%s] Scoutnet profile fetch failed. Status: %d, Error: %s, Detail: %s", 
                    correlationId, response.statusCode(), errorType, errorDetail);
                return null;
            }
            
            return response.body();
        } catch (java.net.http.HttpTimeoutException e) {
            log.errorf("[%s] Scoutnet API timeout during profile fetch: %s", correlationId, e.getMessage());
            return null;
        } catch (java.net.ConnectException e) {
            log.errorf("[%s] Cannot connect to Scoutnet API for profile fetch: %s", correlationId, e.getMessage());
            return null;
        } catch (Exception e) {
            log.errorf("[%s] Unexpected error during Scoutnet profile fetch: %s", correlationId, e.getClass().getSimpleName());
            return null;
        }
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
     * Fetches the raw roles JSON for hashing purposes.
     */
    public String getRolesJson(String token, String correlationId) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(ROLES_URL))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

            HttpResponse<String> response = SHARED_HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
            
            if (response.statusCode() != 200) {
                String errorType = getErrorType(response.statusCode());
                String errorDetail = tryParseErrorResponse(response.body());
                log.warnf("[%s] Scoutnet roles fetch failed. Status: %d, Error: %s, Detail: %s", 
                    correlationId, response.statusCode(), errorType, errorDetail);
                return null;
            }
            
            return response.body();
        } catch (java.net.http.HttpTimeoutException e) {
            log.errorf("[%s] Scoutnet API timeout during roles fetch: %s", correlationId, e.getMessage());
            return null;
        } catch (java.net.ConnectException e) {
            log.errorf("[%s] Cannot connect to Scoutnet API for roles fetch: %s", correlationId, e.getMessage());
            return null;
        } catch (Exception e) {
            log.errorf("[%s] Unexpected error during Scoutnet roles fetch: %s", correlationId, e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Refreshes a persistent Scoutnet token via /api/refresh_token.
     *
     * @return The new token string, or null if refresh failed.
     */
    public String refreshToken(String currentToken, String correlationId) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(REFRESH_TOKEN_URL))
                .header("Authorization", "Bearer " + currentToken)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();

            HttpResponse<String> response = SHARED_HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                String errorType = getErrorType(response.statusCode());
                String errorDetail = tryParseErrorResponse(response.body());
                log.warnf("[%s] Scoutnet token refresh failed. Status: %d, Error: %s, Detail: %s",
                    correlationId, response.statusCode(), errorType, errorDetail);
                return null;
            }

            AuthResponse authResponse = SHARED_OBJECT_MAPPER.readValue(response.body(), AuthResponse.class);
            return authResponse != null ? authResponse.getToken() : null;
        } catch (java.net.http.HttpTimeoutException e) {
            log.errorf("[%s] Scoutnet API timeout during token refresh: %s", correlationId, e.getMessage());
            return null;
        } catch (java.net.ConnectException e) {
            log.errorf("[%s] Cannot connect to Scoutnet API for token refresh: %s", correlationId, e.getMessage());
            return null;
        } catch (Exception e) {
            log.errorf("[%s] Unexpected error during Scoutnet token refresh: %s", correlationId, e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Asks Scoutnet's planned link endpoint which member accounts a personnummer is approved for (D14).
     * The caller must only pass a personnummer taken from an e-ID assertion of the current login.
     *
     * @return the accounts, or null if the endpoint is unavailable (not there yet, or an error): keep the cached links.
     */
    public List<LinkedAccount> linkAccounts(String serviceToken, String personnummer, String correlationId) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(LINK_ACCOUNTS_URL))
                .header("Authorization", "Bearer " + serviceToken)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(SHARED_OBJECT_MAPPER.writeValueAsString(Map.of("personnummer", personnummer))))
                .build();
            HttpResponse<String> response = SHARED_HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                log.debugf("[%s] Scoutnet link endpoint answered %d", correlationId, response.statusCode());
                return null;
            }
            return SHARED_OBJECT_MAPPER.readValue(response.body(),
                SHARED_OBJECT_MAPPER.getTypeFactory().constructCollectionType(List.class, LinkedAccount.class));
        } catch (Exception e) {
            log.warnf("[%s] Scoutnet link endpoint failed: %s", correlationId, e.getClass().getSimpleName());
            return null;
        }
    }
}
