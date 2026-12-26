package com.kao.gateway.security

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

class MutualTlsHandshakeTests {
    @Test
    fun `completes TLS 1_3 mutual authentication with trusted RSA identities`(@TempDir tempDir: Path) {
        assertTrue(runHandshake(tempDir, arrayOf("TLSv1.3")))
    }

    @Test
    fun `rejects TLS 1_2 downgrade when server requires TLS 1_3`(@TempDir tempDir: Path) {
        assertFalse(runHandshake(tempDir, arrayOf("TLSv1.2")))
    }

    @Test
    fun `rejects an untrusted server certificate chain`(@TempDir tempDir: Path) {
        assertFalse(runHandshake(tempDir, arrayOf("TLSv1.3"), trustServer = false))
    }

    @Test
    fun `rejects a server hostname mismatch`(@TempDir tempDir: Path) {
        assertFalse(runHandshake(tempDir, arrayOf("TLSv1.3"), hostname = "127.0.0.1"))
    }

    private fun runHandshake(
        directory: Path,
        clientProtocols: Array<String>,
        trustServer: Boolean = true,
        hostname: String = "localhost",
    ): Boolean {
        val serverStore = createIdentityStore(directory, "server", "CN=localhost", "serverAuth", "dns:localhost")
        val clientStore = createIdentityStore(
            directory,
            "client",
            "CN=mtls-test-client",
            "clientAuth",
            "uri:spiffe://test/client",
        )
        val serverContext = sslContext(serverStore, clientStore)
        val clientTrustStore = if (trustServer) serverStore else emptyKeyStore()
        val clientContext = sslContext(clientStore, clientTrustStore)
        val serverSocket = serverContext.serverSocketFactory.createServerSocket(0) as SSLServerSocket
        serverSocket.enabledProtocols = arrayOf("TLSv1.3")
        serverSocket.needClientAuth = true
        val executor = Executors.newSingleThreadExecutor()
        val serverResult = executor.submit<Boolean> {
            try {
                (serverSocket.accept() as SSLSocket).use { socket ->
                    socket.startHandshake()
                    if (socket.inputStream.read() != 7) return@submit false
                    socket.outputStream.write(9)
                    true
                }
            } catch (_: Exception) {
                false
            }
        }

        val handshakeSucceeded = try {
            (clientContext.socketFactory.createSocket(hostname, serverSocket.localPort) as SSLSocket).use { socket ->
                socket.soTimeout = 5_000
                socket.enabledProtocols = clientProtocols
                socket.sslParameters = socket.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                socket.startHandshake()
                socket.outputStream.write(7)
                socket.inputStream.read() == 9
            }
        } catch (_: SSLException) {
            false
        } finally {
            serverSocket.close()
        }

        val serverAccepted = serverResult.get(6, TimeUnit.SECONDS)
        executor.shutdownNow()
        return handshakeSucceeded && serverAccepted
    }

    private fun createIdentityStore(
        directory: Path,
        alias: String,
        subject: String,
        extendedKeyUsage: String,
        subjectAlternativeName: String,
    ): KeyStore {
        val storePath = directory.resolve("$alias.p12")
        val javaHome = Path.of(System.getProperty("java.home"))
        val executable = if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
            "keytool.exe"
        } else {
            "keytool"
        }
        val keytool = javaHome.resolve("bin").resolve(executable)
        val process = ProcessBuilder(
            keytool.toString(),
            "-genkeypair",
            "-alias", alias,
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "30",
            "-dname", subject,
            "-ext", "EKU=$extendedKeyUsage",
            "-ext", "SAN=$subjectAlternativeName",
            "-storetype", "PKCS12",
            "-keystore", storePath.toString(),
            "-storepass", STORE_PASSWORD,
            "-keypass", STORE_PASSWORD,
            "-noprompt",
        ).redirectErrorStream(true).start()
        process.inputStream.use { it.readBytes() }
        check(process.waitFor() == 0) { "Unable to create temporary TLS test identity" }

        return KeyStore.getInstance("PKCS12").apply {
            Files.newInputStream(storePath).use { load(it, STORE_PASSWORD.toCharArray()) }
        }
    }

    private fun sslContext(identityStore: KeyStore, trustStore: KeyStore): SSLContext {
        val keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keyManagerFactory.init(identityStore, STORE_PASSWORD.toCharArray())
        val trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        trustManagerFactory.init(trustStore)
        return SSLContext.getInstance("TLS").apply {
            init(keyManagerFactory.keyManagers, trustManagerFactory.trustManagers, null)
        }
    }

    private fun emptyKeyStore(): KeyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, STORE_PASSWORD.toCharArray())
    }

    private companion object {
        const val STORE_PASSWORD = "temporary-test-only"
    }
}
