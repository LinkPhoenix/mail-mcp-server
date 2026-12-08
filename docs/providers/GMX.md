# GMX

| Service | GMX.com | GMX Germany | Encryption |
| --- | --- | --- | --- |
| IMAP | imap.gmx.com:993 | imap.gmx.net:993 | Implicit TLS |
| SMTP | mail.gmx.com:587 | mail.gmx.net:587 | STARTTLS |

Choose `MAIL_PROVIDER=gmx` or `gmx-de` according to the provider help page for the account. Enable POP3/IMAP access in GMX settings and create an application-specific password under Security Options. Set `OAUTH_ALLOWED_EMAILS` to the full mailbox address. Enter the address and app password in the Mail MCP consent form over HTTPS. Leave writes disabled during the first connection and try `list_folders`.

GMX provider OAuth has not been verified. Recheck IMAP activation if access stops after a long inactive period. SMTP submission requires both a configured write scope and a local human approval.

[GMX.com settings](https://support.gmx.com/pop-imap/imap/server.html) · [GMX Germany settings](https://hilfe.gmx.net/pop-imap/imap/imap-serverdaten.html) · [Enable IMAP](https://support.gmx.com/pop-imap/toggle.html) · [App passwords](https://support.gmx.com/security/2fa/application-specific-passwords.html)
