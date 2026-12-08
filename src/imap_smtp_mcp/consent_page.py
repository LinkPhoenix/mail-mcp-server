"""Browser-only presentation of validated OAuth requests."""

import base64
import hashlib
import html
from urllib.parse import urlsplit

from starlette.responses import HTMLResponse

ICON_PATH = "/assets/mail-mcp-icon.png"

_STYLE = """
* { box-sizing: border-box; }
:root { color-scheme: light; font-family: system-ui, sans-serif; color: #17243b; background: #f0f3f8; }
body { margin: 0; min-height: 100vh; display: grid; align-items: center; padding: clamp(12px, 4vw, 48px); }
main { width: min(100%, 56rem); margin: auto; overflow: hidden; border: 1px solid #d5deeb;
       border-radius: 20px; background: #fff; box-shadow: 0 16px 48px #182f5520; }
.access, .credentials { padding: clamp(20px, 4.5vw, 42px); min-width: 0; }
.access { background: #142946; color: #f5f8ff; }
.brand { display: flex; align-items: center; gap: .55rem; color: #c4d6ef; font-size: .85rem;
         font-weight: 750; letter-spacing: .035em; margin: 0 0 1.3rem; }
.brand img { display: block; border: 1px solid #405572; border-radius: 9px; }
h1 { margin: 0; font-size: clamp(1.7rem, 3.8vw, 2.45rem); line-height: 1.1; letter-spacing: -.035em; }
h2 { font-size: 1.1rem; margin: 0 0 .8rem; }
.access h2 { margin-top: 1.6rem; }
p, li, dd { line-height: 1.5; }
.access ul { list-style: none; padding: 0; margin: 0; }
.access li { padding: .48rem 0 .48rem 1.1rem; border-top: 1px solid #405572; position: relative; }
.access li::before { content: ""; position: absolute; width: .38rem; height: .38rem; left: 0;
                    top: 1.05rem; background: #94dccc; border-radius: 50%; }
.restricted { color: #c4d6ef; font-size: .9rem; margin-bottom: 0; }
.field { display: grid; gap: .45rem; margin: 0 0 1rem; font-weight: 650; }
input { font: inherit; font-weight: 400; width: 100%; min-width: 0; min-height: 46px; padding: .65rem .8rem;
        color: #17243b; border: 1px solid #8797ae; border-radius: 9px; background: #fff; }
a { color: #184a9d; text-underline-offset: .15em; overflow-wrap: anywhere; }
.help { font-size: .88rem; margin: -.35rem 0 1.15rem; }
.buttons { display: flex; flex-wrap: wrap; gap: .55rem; margin: 1.35rem 0; }
button, .button { font: inherit; font-weight: 700; min-height: 44px; cursor: pointer; border: 1px solid #8797ae;
                 border-radius: 9px; padding: .6rem 1rem; color: #17243b; background: #fff; }
.primary { color: #fff; background: #194993; border-color: #194993; flex: 1 1 auto; }
.button { display: inline-flex; align-items: center; text-decoration: none; }
:focus-visible { outline: 3px solid #286bcf; outline-offset: 3px; }
details { border-top: 1px solid #d5deeb; padding-top: .9rem; font-size: .88rem; }
summary { cursor: pointer; min-height: 28px; font-weight: 650; }
dt { margin-top: .6rem; font-weight: 650; }
dd { margin: 0; overflow-wrap: anywhere; }
.error { width: min(100%, 36rem); }
@media (min-width: 48rem) {
    .consent { display: grid; grid-template-columns: 1fr 1.02fr; }
    .credentials { align-self: center; }
}
@media (max-width: 29rem) { .buttons > * { width: 100%; } }
"""
_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()

_PERMISSIONS = {
    "mail.read": ("Read messages and folders", "Lire les messages et les dossiers"),
    "mail.search": ("Search your mailbox", "Rechercher dans votre boîte"),
    "mail.draft": (
        "Prepare and edit drafts stored on this server",
        "Préparer et modifier des brouillons sur ce serveur",
    ),
    "mail.organize": (
        "Mark, archive, copy and move messages",
        "Marquer, archiver, copier et déplacer des messages",
    ),
    "mail.folders.manage": ("Create and rename folders", "Créer et renommer des dossiers"),
    "mail.send": (
        "Send drafts after operator approval",
        "Envoyer des brouillons après validation par l’opérateur",
    ),
    "mail.delete": ("Move messages to Trash", "Placer des messages dans la corbeille"),
    "mail.attachments.read": ("Read attachments", "Consulter les pièces jointes"),
    "offline_access": (
        "Keep the connection active between sessions",
        "Maintenir la connexion entre les sessions",
    ),
}
_GMX_HELP = {
    "imap.gmx.com": "https://support.gmx.com/security/2fa/application-specific-passwords.html",
    "imap.gmx.net": "https://hilfe.gmx.net/sicherheit/2fa/anwendungsspezifisches-passwort.html",
}


def french(locales: str, accept_language: str) -> bool:
    for locale in locales.split() + accept_language.replace(",", " ").split():
        language = locale.split(";", 1)[0].split("-", 1)[0].lower()
        if language in {"fr", "en"}:
            return language == "fr"
    return False


def _page(
    content: str, title: str, fr: bool, status: int, callback_origin: str = ""
) -> HTMLResponse:
    language = "fr" if fr else "en"
    form_action = f"'self' {callback_origin}" if callback_origin else "'none'"
    return HTMLResponse(
        f"""<!doctype html>
<html lang="{language}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} · Mail MCP</title><link rel="icon" type="image/png" href="{ICON_PATH}">
<style>{_STYLE}</style></head>
<body>{content}</body></html>""",
        status_code=status,
        headers={
            "Content-Security-Policy": f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; "
            f"img-src 'self'; form-action {form_action}; frame-ancestors 'none'; base-uri 'none'",
            "X-Frame-Options": "DENY",
        },
    )


def consent_page(
    *,
    action: str,
    csrf: str,
    client_id: str,
    callback: str,
    issuer: str,
    resource: str,
    scopes: str,
    imap_host: str,
    xoauth2: bool,
    fr: bool,
) -> HTMLResponse:
    def label(en: str, french: str) -> str:
        return french if fr else en

    callback_url = urlsplit(callback)
    callback_origin = f"{callback_url.scheme}://{callback_url.netloc}"
    is_chatgpt = callback == "https://chatgpt.com/connector_platform_oauth_redirect"
    client = "ChatGPT" if is_chatgpt else html.escape(callback_url.hostname or callback_url.scheme)
    gmx = imap_host in _GMX_HELP
    title = (
        label("Connect your GMX mailbox", "Connecter votre boîte GMX")
        if gmx
        else label("Connect your mailbox", "Connecter votre boîte mail")
    )
    if is_chatgpt:
        title += label(" to ChatGPT", " à ChatGPT")
    requested = set(scopes.split())
    permissions = "".join(
        f"<li>{html.escape(label(*description))}</li>"
        for scope, description in _PERMISSIONS.items()
        if scope in requested
    )
    limited = ""
    if requested.isdisjoint({"mail.send", "mail.delete"}):
        limited = label(
            "This connection cannot send messages or move them to Trash.",
            "Cette connexion ne permet ni l’envoi ni la mise à la corbeille.",
        )
    elif "mail.send" not in requested:
        limited = label(
            "This connection cannot send messages.", "Cette connexion ne permet pas l’envoi."
        )
    elif "mail.delete" not in requested:
        limited = label(
            "This connection cannot move messages to Trash.",
            "Cette connexion ne permet pas la mise à la corbeille.",
        )
    credential = (
        label("Provider access token", "Jeton d’accès du fournisseur")
        if xoauth2
        else label("App password", "Mot de passe d’application")
    )
    help_link = ""
    if gmx and not xoauth2:
        help_link = f'''<p class="help"><a href="{
            _GMX_HELP[imap_host]
        }" target="_blank" rel="noopener noreferrer">{
            label(
                "How to create a GMX app password (opens in a new tab)",
                "Créer un mot de passe d’application GMX (nouvel onglet)",
            )
        }</a></p>'''
    smtp = ""
    if "mail.send" in requested:
        smtp = f"""<label class="field" for="smtp-secret">{label("Separate SMTP secret (optional)", "Secret SMTP distinct (facultatif)")}
<input id="smtp-secret" name="smtp_secret" type="password" maxlength="4096"></label>"""
    content = f"""<main class="consent">
<section class="access" aria-labelledby="access-heading">
<p class="brand"><img src="{ICON_PATH}" width="44" height="44" alt="">Mail MCP</p>
<h1>{title}</h1>
<h2 id="access-heading">{label("Requested permissions", "Autorisations demandées")}</h2>
<ul>{permissions}</ul>
{f'<p class="restricted">{limited}</p>' if limited else ""}
</section>
<section class="credentials" aria-labelledby="credentials-heading">
<h2 id="credentials-heading">{label("Mailbox sign-in", "Identifiants de messagerie")}</h2>
<form method="post" action="{html.escape(action, quote=True)}">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<label class="field" for="account">{label("Mailbox address", "Adresse de messagerie")}
<input id="account" type="email" name="account" maxlength="254" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
<label class="field" for="imap-secret">{credential}
<input id="imap-secret" type="password" name="imap_secret" maxlength="4096" autocomplete="current-password" required></label>
{help_link}{smtp}
<div class="buttons">
<button class="primary" name="decision" value="allow">{label("Authorize access", "Autoriser l’accès")}</button>
<button name="decision" value="deny" formnovalidate>{label("Cancel", "Annuler")}</button>
</div></form>
<details>
<summary>{label("Technical details", "Détails techniques")}</summary>
<dl><dt>Client</dt><dd>{client} · {html.escape(client_id)}</dd>
<dt>{label("Server", "Serveur")}</dt><dd>{html.escape(issuer)}</dd>
<dt>{label("Callback", "Adresse de retour")}</dt><dd>{html.escape(callback)}</dd>
<dt>{label("Resource", "Ressource")}</dt><dd>{html.escape(resource)}</dd>
<dt>Scopes OAuth</dt><dd>{html.escape(scopes)}</dd></dl>
</details>
</section></main>"""
    return _page(content, title, fr, 200, callback_origin)


def error_page(error: str, fr: bool, retry: str | None) -> HTMLResponse:
    title = "Connexion interrompue" if fr else "Connection interrupted"
    description = {
        "access_denied": (
            "Vérifiez votre adresse, le mot de passe d’application ou le jeton, et l’activation d’IMAP.",
            "Check your mailbox address, app password or token, and that IMAP access is enabled.",
        ),
        "temporarily_unavailable": (
            "Attendez quelques minutes avant de réessayer.",
            "Wait a few minutes before trying again.",
        ),
    }.get(
        error,
        (
            "Le formulaire a expiré ou la demande n’est plus valide.",
            "The form has expired or the request is no longer valid.",
        ),
    )
    instruction = (
        "Retournez dans votre application pour relancer la connexion."
        if fr
        else "Return to your application to start the connection again."
    )
    action = (
        f'<a class="button primary" href="{html.escape(retry, quote=True)}">'
        f"{'Recommencer' if fr else 'Start again'}</a>"
        if retry
        else f"<p>{instruction}</p>"
    )
    return _page(
        f'<main class="error"><section class="credentials"><h1>{title}</h1>'
        f"<p>{description[0 if fr else 1]}</p>{action}</section></main>",
        title,
        fr,
        429 if error == "temporarily_unavailable" else 400,
    )
