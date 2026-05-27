package com.example.tls;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

/**
 * HTTPS server using JDK default key selection (serverAuth EKU) and requiring a client certificate
 * signed/trusted via the same JKS (client entry with clientAuth EKU).
 */
public final class ServerApp {

    public static void main(String[] args) throws Exception {
        KeystoreSslSupport.printStoreSummary();

        SSLContext sslContext = KeystoreSslSupport.createSslContext();

        HttpsServer server = HttpsServer.create(new InetSocketAddress(TlsConstants.SERVER_PORT), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
            @Override
            public void configure(HttpsParameters params) {
                super.configure(params);
                params.setProtocols(new String[]{"TLSv1.2"});
                params.setNeedClientAuth(true);
            }
        });
        server.createContext("/hello", new HelloHandler());
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();

        System.out.println();
        System.out.println("Server listening on https://localhost:" + TlsConstants.SERVER_PORT + "/hello");
        System.out.println("Identity: JDK KeyManager (serverAuth EKU)");
        System.out.println("Client authentication: required");
        System.out.println("Press Ctrl+C to stop.");
    }

    private static final class HelloHandler implements HttpHandler {

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(405, -1);
                exchange.close();
                return;
            }

            String peerInfo = describePeer(exchange);
            String body = "Hello from TLS server! " + peerInfo + "\n";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);

            exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
            System.out.println("Served /hello -> " + peerInfo.trim());
        }

        private static String describePeer(HttpExchange exchange) {
            // needClientAuth=true: reaching this handler means the client cert was accepted.
            String remote = exchange.getRemoteAddress().toString();
            if (exchange.getPrincipal() != null) {
                return "Peer=" + exchange.getPrincipal().getName() + " from " + remote;
            }
            return "Mutual TLS client certificate validated for " + remote;
        }
    }
}
