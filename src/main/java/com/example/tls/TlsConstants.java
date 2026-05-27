package com.example.tls;

import java.nio.file.Path;

public final class TlsConstants {

    public static final String KEYSTORE_PATH = System.getProperty(
            "tls.keystore",
            Path.of("keystore.jks").toAbsolutePath().toString());
    public static final String TRUSTSTORE_PATH = System.getProperty(
            "tls.truststore",
            Path.of("trustStore.jks").toAbsolutePath().toString());
    public static final char[] STORE_PASSWORD = System.getProperty(
            "tls.store.password",
            System.getProperty("tls.keystore.password", "changeit")).toCharArray();

    public static final String SERVER_ALIAS = "server";
    public static final String CLIENT_ALIAS = "client";

    public static final int SERVER_PORT = Integer.parseInt(
            System.getProperty("tls.server.port", "8443"));
    public static final String SERVER_HOST = System.getProperty(
            "tls.server.host", "localhost");
    public static final String SERVER_URL = "https://" + SERVER_HOST + ":" + SERVER_PORT + "/hello";

    private TlsConstants() {
    }
}
