package org.busystack.dav;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class DependencyBoundaryTest {
  @Test
  void runtimeClassesAndSignaturesStayIndependentOfApplicationsAndTheirDomainLibraries()
      throws Exception {
    try (var files = Files.walk(Path.of("target/classes"))) {
      for (var file : files.filter(p -> p.toString().endsWith(".class")).toList()) {
        var constants = Files.readString(file, StandardCharsets.ISO_8859_1);
        assertThat(constants).as("%s", file).doesNotContain(
            "org/busystack/caldav/", "org/busystack/carddav/", "org/busystack/webdav/",
            "net/fortuna/ical4j/", "ezvcard/", "software/amazon/awssdk/");
      }
    }
  }
}
