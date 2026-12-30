package org.busystack.dav.management;

import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.UUID;
import org.busystack.dav.account.AccountService;
import org.busystack.dav.config.DeploymentProperties;
import org.busystack.dav.security.IssuanceIntents;
import org.busystack.dav.security.IssuancePages;
import org.busystack.dav.security.RecentAuthentication;
import org.busystack.dav.security.audit.SecurityAudit;
import org.busystack.dav.security.session.SessionSecurity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

/** Optional account portal for services without their own administration interface. */
@Controller
public class AccountHome {
  private static final String PURPOSE = "dav-basic";
  private final AccountService accounts;
  private final org.busystack.dav.security.DigestCredentials digests;
  private final boolean digestEnabled;
  private final SessionSecurity sessions;
  private final SecurityAudit audit;
  private final IssuanceIntents intents;
  private final DeploymentProperties deployment;
  private final JdbcTemplate jdbc;

  public AccountHome(AccountService accounts, SessionSecurity sessions, SecurityAudit audit,
      IssuanceIntents intents, DeploymentProperties deployment, JdbcTemplate jdbc,
      org.busystack.dav.security.DigestCredentials digests,
      org.springframework.beans.factory.ObjectProvider<org.busystack.dav.security.DavDigest> valve) {
    this.digests = digests;
    this.digestEnabled = valve.getIfAvailable() != null;
    this.accounts = accounts;
    this.sessions = sessions;
    this.audit = audit;
    this.intents = intents;
    this.deployment = deployment;
    this.jdbc = jdbc;
  }

  @GetMapping({"/", "/security", "/connections", "/security/credentials", "/admin"})
  public String overview(Authentication auth, Model model) {
    var viewer = sessions.assertCurrent(auth);
    model.addAttribute("digestEnabled", digestEnabled);
    model.addAttribute("endpoint", deployment.davRoot());
    model.addAttribute("passwords", jdbc.queryForList("""
        SELECT id,label,expires_at FROM public.dav_credentials
        WHERE account_id=? AND revoked_at IS NULL AND expires_at>now()
        ORDER BY created_at DESC,id
        """, viewer.id()));
    return "dav-account";
  }

  @GetMapping("/security/credentials/new")
  public String create(Authentication auth, Model model, HttpServletResponse response) {
    RecentAuthentication.requireMfa(auth);
    IssuancePages.protect(response);
    model.addAttribute("intent", intents.prepare(auth, IssuanceIntents.Purpose.APPLICATION_PASSWORD, PURPOSE).id());
    if (digestEnabled) model.addAttribute("digestIntent",
        intents.prepare(auth, IssuanceIntents.Purpose.APPLICATION_PASSWORD, "dav-digest").id());
    return overview(auth, model);
  }

  @PostMapping("/credentials/digest")
  @Transactional
  public String digest(Authentication auth, @RequestParam UUID intent, @RequestParam String label,
      @RequestParam int days, Model model, HttpServletResponse response) {
    RecentAuthentication.requireMfa(auth);
    IssuancePages.protect(response);
    if (!digestEnabled) throw new org.springframework.security.access.AccessDeniedException("Digest disabled");
    var viewer = sessions.assertForReset(auth);
    var claim = intents.claim(viewer, intent, IssuanceIntents.Purpose.APPLICATION_PASSWORD, "dav-digest");
    if (claim.consumed()) return "redirect:/security/credentials";
    if (days < 1 || days > 365) throw new IllegalArgumentException("Invalid lifetime");
    var credential = digests.issue(viewer.id(), label, Instant.now().plusSeconds(days * 86400L));
    audit.record(viewer.id(), SecurityAudit.Action.APPLICATION_PASSWORD_ISSUED, SecurityAudit.Outcome.SUCCESS, null);
    intents.consume(claim, credential.id());
    model.addAttribute("issued", new AccountService.IssuedCredential(credential.id(), credential.login(),
        credential.secret(), credential.expiresAt()));
    return overview(auth, model);
  }

  @PostMapping("/credentials")
  @Transactional
  public String issue(Authentication auth, @RequestParam UUID intent, @RequestParam String label,
      @RequestParam int days, Model model, HttpServletResponse response) {
    RecentAuthentication.requireMfa(auth);
    IssuancePages.protect(response);
    var viewer = sessions.assertForReset(auth);
    var claim = intents.claim(viewer, intent, IssuanceIntents.Purpose.APPLICATION_PASSWORD, PURPOSE);
    if (claim.consumed()) return "redirect:/security/credentials";
    if (days < 1 || days > 365) throw new IllegalArgumentException("Invalid lifetime");
    var credential = accounts.issueDavCredential(viewer.id(), label, Instant.now().plusSeconds(days * 86400L));
    audit.record(viewer.id(), SecurityAudit.Action.APPLICATION_PASSWORD_ISSUED, SecurityAudit.Outcome.SUCCESS, null);
    intents.consume(claim, credential.id());
    model.addAttribute("issued", credential);
    return overview(auth, model);
  }

  @PostMapping("/credentials/{id}/revoke")
  @Transactional
  public String revoke(Authentication auth, @PathVariable UUID id) {
    RecentAuthentication.requireMfa(auth);
    accounts.revokeDav(sessions.assertForReset(auth).id(), id);
    return "redirect:/security/credentials";
  }

  @PostMapping("/admin/accounts/disable")
  @Transactional
  public String disable(Authentication auth, @RequestParam String username,
      @RequestParam(defaultValue = "false") boolean confirmed) {
    RecentAuthentication.requireMfa(auth);
    if (!confirmed || !AccountService.validUsername(username))
      throw new org.springframework.security.access.AccessDeniedException("Confirmation required");
    // Take the actor and target locks in the same order for concurrent administrators.
    jdbc.queryForList("""
        SELECT id FROM public.accounts WHERE username IN (?,?) ORDER BY id FOR UPDATE
        """, UUID.class, auth.getName(), username);
    var actor = sessions.assertForReset(auth);
    var target = accounts.find(username);
    if (!accounts.find(actor.id()).administrator() || target == null
        || !target.enabled() || target.id().equals(actor.id()))
      throw new org.springframework.security.access.AccessDeniedException("Account unavailable");
    accounts.disable(target.id());
    audit.targeted(actor.id(), SecurityAudit.Action.ACCOUNT_DISABLED, SecurityAudit.Outcome.SUCCESS,
        SecurityAudit.TargetType.ACCOUNT, target.id(), null);
    return "redirect:/admin?disabled";
  }

  @PostMapping("/admin/accounts")
  @Transactional
  public String addAccount(Authentication auth, @RequestParam String username,
      @RequestParam String displayName, @RequestParam String password) {
    RecentAuthentication.requireMfa(auth);
    var viewer = sessions.assertForReset(auth);
    if (!accounts.find(viewer.id()).administrator())
      throw new org.springframework.security.access.AccessDeniedException("Administrator required");
    var created = accounts.provision(username, displayName, password, false);
    audit.targeted(viewer.id(), SecurityAudit.Action.ACCOUNT_CREATED, SecurityAudit.Outcome.SUCCESS,
        SecurityAudit.TargetType.ACCOUNT, created, null);
    return "redirect:/admin";
  }
}
