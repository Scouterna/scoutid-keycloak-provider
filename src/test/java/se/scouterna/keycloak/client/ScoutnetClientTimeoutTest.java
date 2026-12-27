package se.scouterna.keycloak.client;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class ScoutnetClientTimeoutTest {

    /** A server that sends the headers and the first byte, then nothing: a per-request timeout does not see that. */
    @Test
    void theTimeoutCoversTheBody() throws IOException {
        CountDownLatch done = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write('{');
            exchange.getResponseBody().flush();
            try {
                done.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        server.start();
        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + server.getAddress().getPort() + "/")).build();
            assertTimeoutPreemptively(Duration.ofSeconds(10), () ->
                assertThrows(HttpTimeoutException.class, () -> ScoutnetClient.send(request, Duration.ofSeconds(1))));
        } finally {
            done.countDown();
            server.stop(0);
        }
    }
}
