package org.busystack.dav.security.password;

import java.util.UUID;
import org.busystack.dav.security.RecentAuthentication;
import org.busystack.dav.security.audit.SecurityAudit;
import org.busystack.dav.security.session.ClientAccessRevocation;
import org.busystack.dav.security.session.SessionSecurity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsPasswordService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Local password lifecycle and the DAO provider's supported adaptive-hash upgrade hook. */
@Service
public class AccountPasswordService implements UserDetailsPasswordService {
  private final JdbcTemplate jdbc;
  private final PasswordEncoder passwords;
  private final SessionSecurity sessions;
  private final ClientAccessRevocation clients;
  private final SecurityAudit audit;

  public AccountPasswordService(
      JdbcTemplate jdbc,
      PasswordEncoder passwords,
      SessionSecurity sessions,
      ClientAccessRevocation clients,
      SecurityAudit audit) {
    this.jdbc = jdbc;
    this.passwords = passwords;
    this.sessions = sessions;
    this.clients = clients;
    this.audit = audit;
  }

  @Transactional
  public void change(Authentication authentication, String current, String replacement, String peer) {
    RecentAuthentication.requireMfa(authentication);
    PasswordPolicy.validate(replacement);
    var account = sessions.assertForReset(authentication);
    String verifier =
        jdbc.queryForObject(
            "SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM external_identities e WHERE e.account_id=a.id) THEN password_hash END FROM accounts a WHERE a.id=?",
            String.class,
            account.id());
    if (verifier == null)
      throw new AccessDeniedException(
          "This account's primary sign-in is managed by its identity provider");
    if (current == null || current.isEmpty() || !passwords.matches(current, verifier))
      throw org.busystack.dav.management.FormValidation.field(
          "currentPassword", "Enter your current password.");
    RecentAuthentication.requireMfa(authentication);
    jdbc.update(
        "UPDATE accounts SET password_hash=? WHERE id=?",
        passwords.encode(replacement),
        account.id());
    jdbc.update("DELETE FROM account_recovery_codes WHERE account_id=?", account.id());
    clients.revoke(account.id(), account.username());
    audit.record(
        account.id(), SecurityAudit.Action.PASSWORD_CHANGED, SecurityAudit.Outcome.SUCCESS, peer);
  }

  @Override
  @Transactional
  public UserDetails updatePassword(UserDetails user, String upgradedHash) {
    UUID captured = SessionSecurity.capturedEpoch(user.getAuthorities());
    if (captured == null)
      throw new CredentialsExpiredException("Account credential changed during sign-in");
    int changed =
        jdbc.update(
            "UPDATE accounts a SET password_hash=? WHERE username=? AND password_hash=? AND security_epoch=? AND enabled AND NOT EXISTS(SELECT 1 FROM external_identities e WHERE e.account_id=a.id)",
            upgradedHash,
            user.getUsername(),
            user.getPassword(),
            captured);
    if (changed != 1)
      throw new CredentialsExpiredException("Account credential changed during sign-in");
    return User.withUserDetails(user).password(upgradedHash).build();
  }
}
