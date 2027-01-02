package org.busystack.dav.security.password;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import org.busystack.dav.security.audit.SecurityHashes;

/** Apply to new local passwords only. Login checks the entire original secret verbatim. */
public final class PasswordPolicy {
  private static final Set<String> BLOCKED = load();
  private static final Set<String> CONTEXT = Set.of(
      "busystack", "webdav", "caldav", "carddav", "administrator", "admin", "keycloak");
  private PasswordPolicy() {}

  private static Set<String> load() {
    try (var input = Objects.requireNonNull(PasswordPolicy.class.getResourceAsStream("blocked.sha256"));
         var reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.US_ASCII))) {
      var entries = reader.lines().collect(Collectors.toUnmodifiableSet());
      if (entries.size() != 15533 || entries.stream().anyMatch(line -> line.length() != 64))
        throw new IllegalStateException("Incomplete local password screening data");
      return entries;
    } catch (IOException ex) {
      throw new IllegalStateException("Local password screening data unavailable", ex);
    }
  }

  public static void validate(String password) {
    if (password == null || password.length() > 512
        || !StandardCharsets.UTF_8.newEncoder().canEncode(password))
      throw new IllegalArgumentException("Enter a valid password of 14 to 256 Unicode characters.");
    int length = password.codePointCount(0, password.length());
    if (length < 14 || length > 256)
      throw new IllegalArgumentException("Use at least fourteen characters and at most 256 characters.");
    // Never send a proposed password or prefix to a network service. Normalization here
    // is only for comparison with excluded terms and has no effect on the verifier.
    var folded = Normalizer.normalize(password, Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
    String letters = folded.replaceAll("[^a-z]", "");
    if (BLOCKED.contains(SecurityHashes.sha256(password))
        || BLOCKED.contains(SecurityHashes.sha256(folded))
        || !letters.isEmpty() && CONTEXT.stream().anyMatch(term ->
            letters.equals(term) || letters.equals(term + term)
                || letters.equals(term + "password") || letters.equals("password" + term)
                || letters.equals("busystack" + term) || letters.equals(term + "busystack")))
      throw new IllegalArgumentException(
          "Choose a different password. Avoid commonly used passwords and service or role names.");
  }
}
