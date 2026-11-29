package io.github.authzenenforcer.spring;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/** A PDP on the loopback interface that records evaluation requests and answers them. */
final class FakePdp implements AutoCloseable {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpServer server;
    private final List<Map<String, Object>> requests = new ArrayList<>();
    private final List<String> authorizations = new ArrayList<>();
    private final List<String> traceparents = new ArrayList<>();
    private final List<String> proofs = new ArrayList<>();
    private Predicate<Map<String, Object>> decision = request -> true;
    private Predicate<String> authorized = authorization -> true;
    private int status = 200;
    private long delayMillis;

    FakePdp() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        // Without metadata, the client uses the default paths
        server.createContext("/", exchange -> respond(exchange, 404, "{}"));
        server.createContext("/access/v1/evaluation", this::evaluate);
        server.start();
    }

    String url() {
        return "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort();
    }

    synchronized void decide(Predicate<Map<String, Object>> decision) {
        this.decision = decision;
    }

    synchronized void status(int status) {
        this.status = status;
    }

    // Answers every request only after the delay
    synchronized void delay(long millis) {
        this.delayMillis = millis;
    }

    // Requests whose Authorization header does not match are answered with 401
    synchronized void authorize(Predicate<String> authorized) {
        this.authorized = authorized;
    }

    synchronized List<String> authorizations() {
        return List.copyOf(authorizations);
    }

    // The DPoP headers of the requests, null where a request had none
    synchronized List<String> proofs() {
        return new ArrayList<>(proofs);
    }

    synchronized List<String> traceparents() {
        return List.copyOf(traceparents);
    }

    synchronized List<Map<String, Object>> requests() {
        return List.copyOf(requests);
    }

    synchronized Map<String, Object> lastRequest() {
        return requests.get(requests.size() - 1);
    }

    synchronized void reset() {
        requests.clear();
        authorizations.clear();
        traceparents.clear();
        proofs.clear();
        decision = request -> true;
        authorized = authorization -> true;
        status = 200;
        delayMillis = 0;
    }

    @SuppressWarnings("unchecked")
    private void evaluate(HttpExchange exchange) throws IOException {
        Map<String, Object> request = JSON.readValue(exchange.getRequestBody().readAllBytes(), Map.class);
        boolean decided;
        int answer;
        long delay;
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        synchronized (this) {
            requests.add(request);
            authorizations.add(authorization);
            traceparents.add(exchange.getRequestHeaders().getFirst("traceparent"));
            proofs.add(exchange.getRequestHeaders().getFirst("DPoP"));
            decided = decision.test(request);
            answer = authorized.test(authorization) ? status : 401;
            delay = delayMillis;
        }
        if (delay > 0) {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        respond(exchange, answer, answer == 200 ? "{\"decision\":" + decided + "}" : "{}");
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
