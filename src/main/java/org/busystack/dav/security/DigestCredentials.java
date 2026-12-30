package org.busystack.dav.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import java.util.function.Predicate;
import org.busystack.dav.xml.XmlCharacters;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

/**
 * Digest-only credentials use the existing revocable application-credential lifecycle.
 * The marker is disjoint from Basic verifiers. Never return stored verifier data to a client.
 */
public class DigestCredentials {
  public static final String REALM = "BusyStack DAV";
  static final String ALGORITHM = "SHA-256";
  private static final String PREFIX = "{digest-sha256-v1}" + REALM + ":";
  private static final SecureRandom RANDOM = new SecureRandom();
  private final JdbcTemplate jdbc;
  private final Predicate<UUID> current;

  public DigestCredentials(JdbcTemplate jdbc, Predicate<UUID> current) {
    this.jdbc = jdbc;
    this.current = current;
  }

  public record Issued(UUID id, String secret, Instant expiresAt) {
    public String login() {
      return "dav-" + id;
    }

    @Override
    public String toString() {
      return "Issued[id=" + id + ", secret=<redacted>]";
    }
  }

  /** Invoke only after the application has confirmed recent MFA and account ownership. */
  @Transactional
  public Issued issue(UUID owner, String label, Instant expiresAt) {
    Instant now = Instant.now();
    if (!XmlCharacters.valid(label) || label.isBlank() || label.length() > 100
        || label.codePoints().anyMatch(Character::isISOControl)
        || expiresAt == null || !expiresAt.isAfter(now) || expiresAt.isAfter(now.plusSeconds(366L * 86400)))
      throw new IllegalArgumentException("Invalid application credential metadata");
    if (jdbc.queryForList("SELECT id FROM public.accounts WHERE id=? AND enabled FOR UPDATE",
        UUID.class, owner).isEmpty() || !current.test(owner))
      throw new IllegalArgumentException("Account unavailable");
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    Issued issued = new Issued(UUID.randomUUID(),
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes), expiresAt);
    try {
      var input = issued.login() + ":" + REALM + ":" + issued.secret();
      var hash = MessageDigest.getInstance(ALGORITHM).digest(input.getBytes(StandardCharsets.US_ASCII));
      jdbc.update("""
          INSERT INTO public.dav_credentials(id,account_id,label,verifier,expires_at)
          VALUES (?,?,?,?,?)
          """, issued.id(), owner, label, PREFIX + HexFormat.of().formatHex(hash), Timestamp.from(expiresAt));
      return issued;
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
  }

  record Identity(UUID accountId, UUID credentialId) implements java.security.Principal {
    @Override
    public String getName() { return "dav-" + credentialId; }
  }

  private record Entry(Identity identity, String verifier) {
    @Override
    public String toString() { return "Entry[redacted]"; }
  }

  private Entry find(String login) {
    if (login == null || login.length() != 40 || !login.startsWith("dav-")) return null;
    UUID id;
    try {
      id = UUID.fromString(login.substring(4));
    } catch (IllegalArgumentException invalid) {
      return null;
    }
    if (!login.equals("dav-" + id)) return null;
    var rows = jdbc.query("""
        SELECT c.account_id,c.verifier FROM public.dav_credentials c
        JOIN public.accounts a ON a.id=c.account_id
        WHERE c.id=? AND c.revoked_at IS NULL AND c.expires_at>now() AND a.enabled
        """, (rs, row) -> new Entry(new Identity(rs.getObject(1, UUID.class), id), rs.getString(2)), id);
    if (rows.size() != 1) return null;
    var entry = rows.getFirst();
    return entry.verifier().startsWith(PREFIX) && current.test(entry.identity().accountId()) ? entry : null;
  }

  String verifier(String login, String realm, String algorithm) {
    if (!REALM.equals(realm) || !ALGORITHM.equals(algorithm)) return null;
    var entry = find(login);
    return entry == null ? null : entry.verifier().substring(PREFIX.length());
  }

  Identity identity(String login) {
    var entry = find(login);
    return entry == null ? null : entry.identity();
  }
}
