package org.busystack.dav.security;

import static org.assertj.core.api.Assertions.*;

import java.util.List;
import org.busystack.dav.security.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class LocalVerifierTest {
  @Test void supportsLongUnicodeAndDoesNotTruncateTheTailOfANewVerifier() {
    var encoder = new PasswordConfiguration().passwords();
    String value = "例".repeat(64) + "A";
    PasswordPolicy.validate(value);
    String encoded = encoder.encode(value);
    assertThat(encoded).startsWith("{pbkdf2-sha256-600k}");
    assertThat(encoder.matches(value, encoded)).isTrue();
    assertThat(encoder.matches("例".repeat(64) + "B", encoded)).isFalse();
    assertThat(encoder.upgradeEncoding(encoded)).isFalse();
    String old = new BCryptPasswordEncoder(12).encode("pre-upgrade local account");
    assertThat(encoder.matches("pre-upgrade local account", old)).isTrue();
    assertThat(encoder.upgradeEncoding(old)).isTrue();
    assertThat(encoder.matches("a".repeat(73), old)).isFalse();
  }

  @Test void screensCommonAndContextSpecificPasswordsOnlyOnNewSecrets() {
    for (var password : List.of("123456789012345", "BUSY-STACK 2027!", "Administrator123",
        "Password-CardDAV!42", "KEYCLOAK-KEYCLOAK"))
      assertThatThrownBy(() -> PasswordPolicy.validate(password))
          .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("different password");
    assertThatCode(() -> PasswordPolicy.validate("long, distinct phrase for local tests"))
        .doesNotThrowAnyException();
  }
}
