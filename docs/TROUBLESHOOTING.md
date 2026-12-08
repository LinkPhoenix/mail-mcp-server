# Troubleshooting

| Symptom | Check |
| --- | --- |
| OAuth callback rejected | Configure the exact callback, including scheme, host, port and path. |
| OAuth resource rejected | Use the public HTTPS URL ending in `/mcp` in the token request. Inspect any proxy rewrite. |
| HTTP 401 on discovery tools | Discover the protected resource metadata from the response, complete OAuth, then supply the bearer. |
| HTTP 403 or 421 | Confirm the original Host is preserved and the client Origin is allowed. |
| HTTP 429 or registration quota | Inspect throttle status, trusted proxy settings and registered clients. |
| GMX authorization fails | Enable IMAP, check the regional preset and generate a dedicated app password. |
| Move fails | Check provider support for native IMAP MOVE and the target folder. |
| Message reference stale | Relist the mailbox. UIDVALIDITY or the folder may have changed. |
| Approval expired | Review the current draft revision, approve its digest and submit during its 15-minute window. |
| SMTP outcome uncertain | Inspect provider evidence for the saved message ID. Repeating the same draft returns stored status. |
| Container exits early | Verify the mount paths, UID 10001 ownership, canonical HTTPS URL and state volume. |

Share the request ID, error category and software versions when reporting errors. Keep credentials and mail data out of tickets.
