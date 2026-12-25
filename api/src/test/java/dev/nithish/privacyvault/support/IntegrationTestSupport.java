package dev.nithish.privacyvault.support;

import dev.nithish.privacyvault.auth.jwt.TestJwtKeys;
import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import java.io.IOException;
import java.net.ServerSocket;
import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.Tag;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;

/**
 * Base class for full-context tests against a real PostgreSQL 16 and Redis.
 *
 * Where they come from depends on -Dpv.it.mode (set by the Maven profiles):
 *   testcontainers (CI, -Pci)       Docker containers, as in production-like CI.
 *   embedded       (local, -Plocal-it)  zonky embedded Postgres + embedded Redis: no Docker needed, which
 *                                     matters because Docker is blocked on the development Mac.
 * Infrastructure is started once per JVM and shared, so the Spring context is cached across test classes.
 */
@Tag("integration")
@SpringBootTest
@AutoConfigureMockMvc
@Import(MutableClock.Config.class)
// All integration tests share one client IP (127.0.0.1); RateLimitIntegrationTest overrides these with the real limits.
@TestPropertySource(properties = {"pv.ratelimit.global-per-minute=100000", "pv.ratelimit.login-per-minute=100000"})
public abstract class IntegrationTestSupport {

    private record Infra(String jdbcUrl, String user, String password, String redisUrl) {
    }

    private static final Infra INFRA = start();
    private static final String JWT_PRIVATE;
    private static final String JWT_PUBLIC;
    private static final String MASTER_KEY = randomKey();
    private static final String HMAC_KEY = randomKey();

    static {
        var pair = TestJwtKeys.newPair();
        JWT_PRIVATE = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
        JWT_PUBLIC = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
    }

    @DynamicPropertySource
    static void infraProperties(DynamicPropertyRegistry r) {
        r.add("DATABASE_URL", INFRA::jdbcUrl);
        r.add("DATABASE_USER", INFRA::user);
        r.add("DATABASE_PASSWORD", INFRA::password);
        r.add("REDIS_URL", INFRA::redisUrl);
        r.add("PV_JWT_PRIVATE_KEY", () -> JWT_PRIVATE);
        r.add("PV_JWT_PUBLIC_KEY", () -> JWT_PUBLIC);
        r.add("PV_MASTER_KEY", () -> MASTER_KEY);
        r.add("PV_HMAC_KEY", () -> HMAC_KEY);
        r.add("PV_ADMIN_GITHUB_IDS", () -> "1000001");
        // Jobs are invoked explicitly by tests; the schedules must not fire mid-test.
        r.add("pv.jobs.enabled", () -> "false");
    }

    private static Infra start() {
        String mode = System.getProperty("pv.it.mode", "testcontainers");
        return "embedded".equals(mode) ? startEmbedded() : startContainers();
    }

    @SuppressWarnings("resource") // lives for the whole JVM; Testcontainers' Ryuk / JVM exit cleans up
    private static Infra startContainers() {
        var pg = new PostgreSQLContainer<>("postgres:16");
        var redis = new GenericContainer<>("redis:7").withExposedPorts(6379);
        pg.start();
        redis.start();
        return new Infra(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword(),
                "redis://" + redis.getHost() + ":" + redis.getMappedPort(6379));
    }

    private static Infra startEmbedded() {
        try {
            EmbeddedPostgres pg = EmbeddedPostgres.start();
            int redisPort = freePort();
            var redis = new redis.embedded.RedisServer(redisPort);
            redis.start();
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    redis.stop();
                    pg.close();
                } catch (IOException ignored) {
                    // JVM is exiting
                }
            }));
            return new Infra(pg.getJdbcUrl("postgres", "postgres"), "postgres", "postgres",
                    "redis://localhost:" + redisPort);
        } catch (IOException e) {
            throw new IllegalStateException("Could not start embedded Postgres/Redis", e);
        }
    }

    private static int freePort() throws IOException {
        try (var s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    private static String randomKey() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }
}
