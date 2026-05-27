package com.example.tls;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

/**
 * Loads shared {@code keystore.jks} (identities) and {@code trustStore.jks} (trusted peer certs).
 * Uses default {@link KeyManagerFactory} (EKU-based key selection) and
 * {@link TrustManagerFactory} (standard PKIX trust of imported certificates).
 */
public final class KeystoreSslSupport {

    private KeystoreSslSupport() {
    }

    public static KeyStore loadKeyStore(Path path) throws GeneralSecurityException, IOException {
        return loadStore(path, "Keystore");
    }

    public static KeyStore loadTrustStore(Path path) throws GeneralSecurityException, IOException {
        return loadStore(path, "Trust store");
    }

    private static KeyStore loadStore(Path path, String label) throws GeneralSecurityException, IOException {
        if (!Files.isRegularFile(path)) {
            throw new IllegalStateException(
                    label + " not found at " + path + ". Run: ./scripts/generate-keystore.sh");
        }
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream in = Files.newInputStream(path)) {
            keyStore.load(in, TlsConstants.STORE_PASSWORD);
        }
        return keyStore;
    }

    public static SSLContext createSslContext() throws GeneralSecurityException, IOException {
        KeyStore keyStore = loadKeyStore(Path.of(TlsConstants.KEYSTORE_PATH));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, TlsConstants.STORE_PASSWORD);

        KeyStore trustStore = loadTrustStore(Path.of(TlsConstants.TRUSTSTORE_PATH));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return sslContext;
    }

    public static void printStoreSummary() throws GeneralSecurityException, IOException {
        KeyStore keyStore = loadKeyStore(Path.of(TlsConstants.KEYSTORE_PATH));
        System.out.println("Keystore: " + TlsConstants.KEYSTORE_PATH);
        printKeyEntries(keyStore);

        KeyStore trustStore = loadTrustStore(Path.of(TlsConstants.TRUSTSTORE_PATH));
        System.out.println("Trust store: " + TlsConstants.TRUSTSTORE_PATH);
        printTrustEntries(trustStore);
    }

    private static void printKeyEntries(KeyStore keyStore) throws GeneralSecurityException {
        var aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (!keyStore.isKeyEntry(alias)) {
                continue;
            }
            Certificate[] chain = keyStore.getCertificateChain(alias);
            if (chain.length == 0 || !(chain[0] instanceof X509Certificate cert)) {
                continue;
            }
            System.out.printf("  [%s] subject=%s%n", alias, cert.getSubjectX500Principal().getName());
            if (cert.getExtendedKeyUsage() != null) {
                System.out.printf("         extendedKeyUsage=%s%n", cert.getExtendedKeyUsage());
            }
        }
    }

    private static void printTrustEntries(KeyStore trustStore) throws GeneralSecurityException {
        var aliases = trustStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            Certificate cert = trustStore.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                System.out.printf("  [%s] subject=%s%n", alias, x509.getSubjectX500Principal().getName());
            }
        }
    }
}
