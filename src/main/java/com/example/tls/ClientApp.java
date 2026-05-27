package com.example.tls;

import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.io.HttpClientResponseHandler;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.client5.http.ssl.DefaultHostnameVerifier;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.reactor.ssl.SSLBufferMode;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import java.nio.charset.StandardCharsets;

/**
 * HTTPS client using Apache HttpClient 5. JDK default key selection (clientAuth EKU)
 * and trusts the server certificate from the same JKS.
 */
public final class ClientApp {

    public static void main(String[] args) throws Exception {
        KeystoreSslSupport.printStoreSummary();

        SSLContext sslContext = KeystoreSslSupport.createSslContext();

        // JDK HttpsServer speaks HTTP/1.1 only; disable ALPN (HttpClient 5 may offer h2 otherwise).
        DefaultClientTlsStrategy tlsStrategy = new DefaultClientTlsStrategy(
                sslContext,
                new String[]{"TLSv1.2"},
                null,
                SSLBufferMode.STATIC,
                new DefaultHostnameVerifier()) {
            @Override
            protected void initializeSocket(SSLSocket socket) {
                super.initializeSocket(socket);
                SSLParameters params = socket.getSSLParameters();
                params.setApplicationProtocols(new String[0]);
                socket.setSSLParameters(params);
            }
        };

        try (CloseableHttpClient httpClient = HttpClients.custom()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                        .setTlsSocketStrategy(tlsStrategy)
                        .build())
                .build()) {

            System.out.println();
            System.out.println("Identity: JDK KeyManager (clientAuth EKU)");
            System.out.println("GET " + TlsConstants.SERVER_URL);

            HttpGet request = new HttpGet(TlsConstants.SERVER_URL);
            HttpClientResponseHandler<Void> handler = response -> {
                int status = response.getCode();
                String body = response.getEntity() == null
                        ? ""
                        : EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
                System.out.println("HTTP status: " + status);
                System.out.println("Response body:");
                System.out.println(body.trim());
                if (status != 200) {
                    throw new IllegalStateException("Unexpected HTTP status: " + status);
                }
                return null;
            };
            httpClient.execute(request, handler);
        }

        System.out.println();
        System.out.println("Mutual TLS handshake and HTTP exchange completed successfully.");
    }
}
