# Mail MCP Server

Self-hosted IMAP and SMTP tools for MCP clients. OAuth-protected Streamable HTTP runs at `/mcp`, with read-only tools enabled by default. GMX is the default endpoint preset. Mail remains with the provider. SQLite holds authorization state, encrypted mailbox credentials and optional outbound drafts.

This fork preserves the history, artwork, attribution and GPL-3.0-or-later license of [Henric Andersson's Personal Email Connector](https://github.com/mrworf/imap-smtp-mcp). See [LICENSE](LICENSE) and [CHANGELOG](CHANGELOG.md).

## Installation rapide en français

1. Préparez un nom d’hôte HTTPS et un réseau Docker externe pour Traefik. Utilisez les paramètres de `.env.example` dans un fichier local nommé `mail-mcp.env`. Renseignez `MAIL_HOSTNAME`, votre adresse GMX et l’URL exacte de retour affichée par votre client MCP. Gardez `MAIL_ENABLE_ACTIONS` vide.
2. Sur votre machine de déploiement, générez trois clés distinctes et donnez au compte du conteneur le droit de les lire.

   ```bash
   python3 scripts/init_secrets.py secrets
   sudo chown 10001:10001 secrets/{signing_key,cookie_key,fernet_key}
   docker compose --env-file mail-mcp.env -f compose.yaml -f compose.traefik.yaml config --quiet
   docker compose --env-file mail-mcp.env -f compose.yaml -f compose.traefik.yaml up -d --build
   ```

3. Activez IMAP chez GMX et créez un mot de passe d’application. Depuis votre client MCP, ouvrez la connexion OAuth et saisissez le mot de passe d’application dans le formulaire HTTPS de votre serveur. Voir [GMX](docs/providers/GMX.md).
4. Utilisez `https://mail-mcp.example.com/mcp` en remplaçant le domaine d’exemple. Dans un espace ChatGPT autorisé, ouvrez Plugins. Vérifiez séparément si votre Dot propose cette connexion. Voir [ChatGPT](docs/integrations/CHATGPT.md) et [ChatGPT Dots](docs/integrations/CHATGPT-DOTS.md).

## Documentation

- [Configuration et presets](docs/CONFIGURATION.md)
- [Deployment, monitoring and recovery](docs/DEPLOYMENT.md), [Portainer](docs/deployment/PORTAINER.md)
- [Client compatibility](docs/COMPATIBILITY.md), [integration index](INTEGRATIONS.md)
- [Architecture and permissions](docs/ARCHITECTURE.md), [security](docs/SECURITY.md), [threat model](docs/THREAT-MODEL.md)
- [Upstream audit](docs/AUDIT.md), [roadmap](docs/ROADMAP.md), [verification](docs/VERIFICATION.md)
- [Migration from /sse](docs/MIGRATION.md), [troubleshooting](docs/TROUBLESHOOTING.md), [contributing](CONTRIBUTING.md)
