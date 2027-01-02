package org.busystack.dav.security;

import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

@Configuration
public class PasswordConfiguration {
  @Bean
  PasswordEncoder passwords() {
    // Keep the format version explicit. Successful legacy login invokes the existing
    // compare-and-set upgrade hook, without rotating the account security epoch.
    String format = "pbkdf2-sha256-600k";
    var kdf = new Pbkdf2PasswordEncoder("", 16, 600_000,
        Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256);
    var encoder = new DelegatingPasswordEncoder(format, Map.of(format, kdf));
    encoder.setDefaultPasswordEncoderForMatches(new BCryptPasswordEncoder(12));
    return encoder;
  }
}
