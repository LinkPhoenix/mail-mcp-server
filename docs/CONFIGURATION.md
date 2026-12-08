# Configuration

The service reads settings at startup. Compose passes the common fields from `.env.example`. Pass further settings in a Compose override.

| Setting | Meaning |
| --- | --- |
| `MCP_PUBLIC_BASE_URL` / `MAIL_HOSTNAME` | Required canonical public HTTPS origin. Compose constructs it using `MAIL_HOSTNAME`. OAuth resource adds `/mcp`. |
| `MCP_HOST`, `MCP_PORT` | Loopback and port 8000 by default. Compose binds the private container interface. |
| `OAUTH_ALLOWED_REDIRECT_URIS` | Required exact callback URLs, comma-separated. Use HTTPS or an explicitly configured HTTP loopback IP callback. |
| `OAUTH_ALLOWED_EMAILS`, `OAUTH_ALLOWED_EMAIL_DOMAINS` | At least one required. Prefer exact addresses. Domain matches are exact and case-insensitive. |
| `OAUTH_SIGNING_KEY_FILE`, `OAUTH_COOKIE_SECRET_FILE`, `OAUTH_ENCRYPTION_KEY_FILE` | Independent generated key files. Use URL-safe Fernet format for encryption. Non-file variants accept equivalent secret values. |
| `MAIL_ENABLE_ACTIONS` | Comma-separated [opt-in actions](SECURITY.md). Empty by default. |
| `MAIL_PROVIDER` | `gmx` by default. Use `custom` for another service. |
| `IMAP_HOST`, `IMAP_PORT`, `IMAP_MODE` | Override the preset. Mode `ssl` means implicit TLS, `starttls` upgrades before authentication. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_MODE` | Override the preset. Use 587 with `starttls` or 465 with `ssl` per provider. |
| `MAIL_IMAP_XOAUTH2`, `MAIL_SMTP_XOAUTH2` | True uses a separately obtained provider access token in consent. Renew with the provider and relink when it expires. |
| `MAIL_PRIVATE_NETWORKS`, `MAIL_CA_BUNDLE` | Explicit private CIDRs and optional mounted CA bundle. Metadata addresses remain blocked. |
| `MAIL_SENT_FOLDER`, `MAIL_TRASH_FOLDER`, `MAIL_ARCHIVE_FOLDER` | Special-use fallbacks. Defaults are Sent, Trash, Archive. |
| `MAIL_APPEND_SENT` | False by default. Enable when the provider does not keep its own sent copy. |
| `MAIL_TRUSTED_PROXIES` | Narrow peer addresses or networks for forwarded IPs. Empty means ignore forwarded-address headers. |
| `MAIL_WEB_ORIGINS` | Optional extra HTTPS origins for MCP requests. Configure CORS separately for browser integrations where needed. |
| `APP_DATA_DIR`, `MAIL_STATE_PATH` | Default SQLite file is `/var/lib/mail-mcp/state-v2.sqlite3`. |
| `MAIL_ACCESS_TTL`, `MAIL_REFRESH_TTL` | Access lifetime 900 s and absolute refresh family lifetime 604800 s. Code lifetime is 180 s. |
| `MAIL_CLIENT_QUOTA`, `MAIL_LOGIN_ATTEMPTS` | 64 persistent client registrations and 5 authorization attempts per peer per ten minutes by default. |
| `MAIL_SOCKET_TIMEOUT`, `MAIL_OPERATION_TIMEOUT`, `MAIL_CONNECTIONS` | 8 s socket timeout, 25 s operation budget, 4 concurrent mail workers. |
| `MAIL_MESSAGE_BYTES`, `MAIL_BODY_CHARS`, `MAIL_REQUEST_BYTES` | 2 MiB bounded MIME fetch, 16000 response body characters, 2 MiB MCP request body. Authorization forms are limited to 16 KiB. |
| `MAIL_ATTACHMENT_BYTES`, `MAIL_ATTACHMENT_COUNT` | 256 KiB per requested payload and 5 outbound attachments by default. |
| `MAIL_LOG_LEVEL` | INFO for structured events. WARNING and ERROR reduce verbosity. |
| `MAIL_IMAGE`, `MAIL_SECRETS_DIR` | Compose image tag and host secret-file directory. |
| `MAIL_CPU_LIMIT`, `MAIL_MEMORY_LIMIT` | Compose defaults to 1 CPU and 256 MiB. |
| `TRAEFIK_NETWORK`, `TRAEFIK_ENTRYPOINT`, `TRAEFIK_CERT_RESOLVER` | Overlay values for the external network, entrypoint and TLS resolver. |

OAuth discovery also advertises offline access. Refresh grants are bound to their original authorization, rotate on each exchange and expire on the configured absolute schedule.

## Presets

IMAP defaults to port 993 and implicit TLS. Verify regional and plan-specific variations with the provider.

| Preset | IMAP | SMTP |
| --- | --- | --- |
| `gmx` | imap.gmx.com | mail.gmx.com · 587 STARTTLS |
| `gmx-de` | imap.gmx.net | mail.gmx.net · 587 STARTTLS |
| `gmail` | imap.gmail.com | smtp.gmail.com · 587 STARTTLS |
| `outlook` | outlook.office365.com | smtp-mail.outlook.com · 587 STARTTLS |
| `microsoft365` | outlook.office365.com | smtp.office365.com · 587 STARTTLS |
| `yahoo` | imap.mail.yahoo.com | smtp.mail.yahoo.com · 465 TLS |
| `icloud` | imap.mail.me.com | smtp.mail.me.com · 587 STARTTLS |
| `fastmail` | imap.fastmail.com | smtp.fastmail.com · 465 TLS |
| `zoho` | imap.zoho.com | smtp.zoho.com · 587 STARTTLS |
| `infomaniak` | mail.infomaniak.com | mail.infomaniak.com · 587 STARTTLS |
| `hostinger` | imap.hostinger.com | smtp.hostinger.com · 465 TLS |
| `ovh-mxplan` | ssl0.ovh.net | ssl0.ovh.net · 465 TLS |

For Stalwart, Mailcow, Mailu and other private backends, choose `custom` and set the certified hostname and ports. Microsoft consumer accounts require Modern Auth. Consult [Google](https://developers.google.com/workspace/gmail/imap/imap-smtp), [Microsoft](https://support.microsoft.com/en-us/outlook/pop-imap-and-smtp-settings-for-outlook-com), [Apple](https://support.apple.com/en-us/102525), [Fastmail](https://www.fastmail.help/hc/en-us/articles/1500000278342-Server-names-and-ports), [Zoho](https://www.zoho.com/mail/help/imap-access.html) and [Hostinger](https://www.hostinger.com/support/1575756-how-to-get-email-account-configuration-details-for-hostinger-email/).
