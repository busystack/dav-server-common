package org.busystack.dav.identity;

import java.sql.SQLException;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;

/** The application explicitly selects both the migration order and its domain history. */
public final class IdentityMigrations {
  private IdentityMigrations() {}

  public static void migrate(DataSource database, Runnable legacy, Runnable domain) {
    // Hold the lock on a separate transaction for the whole sequence. Flyway
    // commits each stream independently. Rollback/connection loss releases it.
    try (var guard = database.getConnection()) {
      guard.setAutoCommit(false);
      try {
        try (var lock = guard.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
          lock.setLong(1, 0x425553594d494752L);
          lock.execute();
        }
        legacy.run();
        stream(database, "dav_common_migrations", "classpath:db/dav-common").migrate();
        domain.run();
      } finally {
        guard.rollback();
      }
    } catch (SQLException failure) {
      throw new IllegalStateException("Could not coordinate DAV schema migrations", failure);
    }
  }

  public static Flyway stream(DataSource database, String history, String location) {
    return Flyway.configure()
        .dataSource(database)
        .defaultSchema(history)
        .schemas(history)
        .locations(location)
        .validateMigrationNaming(true)
        .validateOnMigrate(true)
        .cleanDisabled(true)
        .baselineOnMigrate(false)
        .load();
  }
}
