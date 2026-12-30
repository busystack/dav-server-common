package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class SyncWindowTest {
  @Test
  void continuationCarriesTheSameWatermarkAndMakesProgress() {
    var window = new SyncWindow(5, 8, false, "");
    assertThat(window.next("first")).isEqualTo(new SyncWindow(5, 8, false, "first"));
    assertThatThrownBy(() -> window.next("first").next("first")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new SyncWindow(8, 5, false, "")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new SyncWindow(1, 5, true, "")).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void positiveLimitsAreBoundedEvenForArbitrarilyLargeDecimals() {
    assertThat(limit("999999999999999999999999")).isEqualTo(100);
    assertThat(limit("1")).isOne();
    for (String invalid : new String[]{"0", "-5", "3.1", "", "+1"})
      assertThatThrownBy(() -> limit(invalid)).isInstanceOf(DavException.class);
  }

  private int limit(String count) {
    var input = "<sync-collection xmlns='DAV:'><limit><nresults>" + count +
        "</nresults></limit></sync-collection>";
    return SyncWindow.limit(parse(input.getBytes(StandardCharsets.UTF_8)), 100);
  }
}
