"""Abruf neuer Nachrichten aus Microsoft 365 (Graph) und IMAP.

Jeder Poller bekommt (config, state) und liefert (nachrichten, neuer_state).
Beim ersten Lauf wird nur der aktuelle Stand gemerkt; alte Mails lösen nichts aus.
Nachricht: {"id", "from", "subject", "body", "date", "ts" (datetime, UTC)}
"""
import base64
import datetime as dt
import email
import html
import imaplib
import os
import re
import time
from email import policy
from email.utils import parseaddr, parsedate_to_datetime
from urllib.parse import quote

import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
ATTACH_MAX_BYTES = int(float(os.environ.get("ATTACH_MAX_MB", "10")) * 1024 * 1024)  # größere Anhänge werden nicht geladen
MAX_PER_POLL = 50
PAGE_SIZE = 25  # Listeneinträge je Antwort von Microsoft (ohne Text); weitere Seiten werden nachgeladen
RETRY_STATUS = {429, 502, 503, 504}
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
PREVIEW_COUNT = 5
TIMEOUT = 20


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def html_to_text(markup: str) -> str:
    markup = re.sub(r"(?is)<(script|style).*?</\1>", "", markup)
    markup = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", markup)
    text = html.unescape(re.sub(r"<[^>]+>", "", markup))
    return re.sub(r"\n{3,}", "\n\n", text).strip()


# ---------- Microsoft 365 ----------

GRAPH_TIMEOUT = httpx.Timeout(45, connect=10)
GRAPH_TRIES = 3


def _request(method: str, url: str, **kwargs) -> httpx.Response:
    """Aufruf bei Microsoft mit Geduld: Antwortet der Dienst nicht rechtzeitig oder bricht die Verbindung ab,
    wird es noch zweimal versucht, bevor der Abruf als fehlgeschlagen gilt."""
    problem = "unbekannt"
    for attempt in range(GRAPH_TRIES):
        pause = 2 + attempt * 3
        try:
            resp = httpx.request(method, url, timeout=GRAPH_TIMEOUT, **kwargs)
            if resp.status_code not in RETRY_STATUS:
                return resp
            # 429 = zu viele Anfragen, 502/503/504 = Störung bei Microsoft: kurz warten und noch einmal versuchen
            problem = f"Microsoft meldet eine vorübergehende Störung (HTTP {resp.status_code})"
            wait = resp.headers.get("Retry-After", "") if hasattr(resp, "headers") else ""
            if str(wait).isdigit():
                pause = min(int(wait), 20)
        except httpx.TimeoutException:
            problem = "Microsoft hat nicht rechtzeitig geantwortet (Zeitüberschreitung)"
        except httpx.TransportError as exc:
            problem = f"Verbindung zu Microsoft gestört ({type(exc).__name__})"
        if attempt < GRAPH_TRIES - 1:
            time.sleep(pause)
    raise RuntimeError(f"{problem}, auch nach {GRAPH_TRIES} Versuchen. Meist vorübergehend; der nächste Abruf versucht es erneut.")


_TOKENS: dict[tuple, tuple[str, float]] = {}


def _graph_token(cfg: dict) -> str:
    """Zugangs-Token von Microsoft. Es gilt etwa eine Stunde und wird so lange wiederverwendet, statt bei jedem Abruf neu geholt."""
    cache_key = (cfg.get("tenant_id"), cfg.get("client_id"), cfg.get("client_secret", ""))
    cached = _TOKENS.get(cache_key)
    if cached and cached[1] > time.time():
        return cached[0]
    token, lifetime = _new_token(cfg)
    _TOKENS[cache_key] = (token, time.time() + max(60, lifetime - 300))
    return token


def _forget_token(cfg: dict):
    _TOKENS.pop((cfg.get("tenant_id"), cfg.get("client_id"), cfg.get("client_secret", "")), None)


def _new_token(cfg: dict) -> tuple[str, int]:
    resp = _request("POST", 
        f"https://login.microsoftonline.com/{cfg['tenant_id']}/oauth2/v2.0/token",
        data={"grant_type": "client_credentials", "client_id": cfg["client_id"],
              "client_secret": cfg.get("client_secret", ""), "scope": "https://graph.microsoft.com/.default"})
    if resp.status_code != 200:
        info = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        raise RuntimeError("Anmeldung bei Microsoft fehlgeschlagen: " + str(info.get("error_description", resp.status_code))[:300])
    data = resp.json()
    return data["access_token"], int(data.get("expires_in") or 3600)


def _graph_error(cfg: dict, resp) -> RuntimeError:
    if resp.status_code == 401:
        _forget_token(cfg)  # Token abgelaufen oder widerrufen: beim nächsten Abruf neu anmelden
    try:
        reason = resp.json()["error"]["message"]
    except Exception:
        reason = getattr(resp, "text", "")
    return RuntimeError(f"Graph-Fehler {resp.status_code}: {str(reason)[:300] or 'ohne nähere Angabe von Microsoft'}")


WELL_KNOWN = {"inbox", "archive", "drafts", "sentitems", "deleteditems", "junkemail", "outbox", "msgfolderroot"}
ALIASES = {"posteingang": "inbox", "archiv": "archive", "junk-e-mail": "junkemail", "gelöschte elemente": "deleteditems"}


def _find_folder(cfg: dict, headers: dict, parent: str | None, name: str) -> str:
    """Sucht einen Ordner per Anzeigename, entweder auf oberster Ebene oder unter einem Elternordner."""
    base = f"{GRAPH}/users/{cfg['mailbox']}/mailFolders"
    url = f"{base}/{parent}/childFolders" if parent else base
    escaped = name.replace("'", "''")
    resp = _request("GET", url, params={"$filter": f"displayName eq '{escaped}'", "$select": "id"}, headers=headers)
    if resp.status_code != 200:
        raise _graph_error(cfg, resp)
    found = resp.json().get("value", [])
    if not found:
        raise RuntimeError(f"Ordner '{name}' nicht gefunden. Schreibweise wie in Outlook, Unterordner mit / trennen.")
    return found[0]["id"]


_FOLDERS: dict[tuple, tuple[str, float]] = {}


def _resolve_folder(cfg: dict, headers: dict) -> str:
    """Wie _lookup_folder, merkt sich das Ergebnis aber eine Stunde: Die Ordner-ID ändert sich nicht, und so entfallen
    bei Unterordnern ein bis zwei zusätzliche Anfragen je Abruf."""
    cache_key = (cfg.get("mailbox"), (cfg.get("folder") or "inbox").strip().lower())
    cached = _FOLDERS.get(cache_key)
    if cached and cached[1] > time.time():
        return cached[0]
    folder = _lookup_folder(cfg, headers)
    _FOLDERS[cache_key] = (folder, time.time() + 3600)
    return folder


def _lookup_folder(cfg: dict, headers: dict) -> str:
    """Erlaubt Pfade wie 'Posteingang/Alarme/Leitstelle', Standardnamen wie 'inbox' oder eine Ordner-ID."""
    parts = [p.strip() for p in (cfg.get("folder") or "inbox").replace("\\", "/").split("/") if p.strip()] or ["inbox"]
    first = ALIASES.get(parts[0].lower(), parts[0])
    if first.lower() in WELL_KNOWN:
        folder = first.lower()
    elif len(parts) == 1 and len(first) > 60 and " " not in first:
        return first  # sieht nach einer Ordner-ID aus
    else:
        folder = _find_folder(cfg, headers, None, first)
    for name in parts[1:]:
        folder = _find_folder(cfg, headers, folder, name)
    return folder


def _graph_messages(cfg: dict, params: dict, limit: int = MAX_PER_POLL) -> list[dict]:
    token = _graph_token(cfg)
    headers = {"Authorization": f"Bearer {token}", "Prefer": 'outlook.body-content-type="text"'}
    folder = _resolve_folder(cfg, headers)
    url = f"{GRAPH}/users/{cfg['mailbox']}/mailFolders/{folder}/messages"
    items: list[dict] = []
    while url and len(items) < limit:
        resp = _request("GET", url, params=params, headers=headers)
        if resp.status_code != 200:
            if resp.status_code == 404:  # Ordner umbenannt oder gelöscht: beim nächsten Abruf neu suchen
                _FOLDERS.pop((cfg.get("mailbox"), (cfg.get("folder") or "inbox").strip().lower()), None)
            raise _graph_error(cfg, resp)
        data = resp.json()
        items.extend(data.get("value", []))
        url, params = data.get("@odata.nextLink"), None
    return items[:limit]


def _graph_body(cfg: dict, item: dict) -> str:
    """Holt den Text einer einzelnen Nachricht. Die Liste wird ohne Texte abgefragt, weil das Umwandeln vieler Mails
    in einer Antwort bei Microsoft zu Zeitüberschreitungen führt. Scheitert es bei einer Nachricht, wird ihr
    Textanfang verwendet, damit eine einzelne problematische Mail nicht das ganze Postfach blockiert."""
    headers = {"Authorization": f"Bearer {_graph_token(cfg)}", "Prefer": 'outlook.body-content-type="text"'}
    try:
        resp = _request("GET", f"{GRAPH}/users/{cfg['mailbox']}/messages/{quote(item['id'], safe='')}", params={"$select": "body"}, headers=headers)
        if resp.status_code == 200:
            return ((resp.json().get("body") or {}).get("content") or "").strip()
        if resp.status_code == 401:
            _forget_token(cfg)
    except RuntimeError:
        pass
    return (item.get("bodyPreview") or "").strip()


OVERLAP_MINUTES = int(os.environ.get("M365_OVERLAP_MIN", "30"))  # so weit schaut jeder Abruf zurück, siehe poll_m365


def _stamp(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _minus(stamp: str, minutes: int) -> str:
    return _stamp(dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")) - dt.timedelta(minutes=minutes))


def poll_m365(cfg: dict, state: dict) -> tuple[list[dict], dict]:
    """Holt neue Nachrichten genau einmal.

    Microsoft ordnet nach dem Eingang im Postfach (receivedDateTime). Eine Nachricht kann aber erst Sekunden oder
    Minuten später im überwachten Ordner auftauchen, etwa wenn eine Posteingangsregel sie verschiebt. Kommen zwei Mails
    kurz nacheinander, ist so manchmal die spätere zuerst im Ordner. Würde der nächste Abruf erst ab der spätesten
    gelesenen Mail suchen, bliebe die frühere für immer liegen. Deshalb schaut jeder Abruf OVERLAP_MINUTES zurück und
    überspringt, was er in diesem Zeitraum schon geliefert hat (state["recent"]: Kennung -> Eingang).
    Vor state["floor"] (Einrichtung oder Zurücksetzen der Quelle) wird nie gesucht.
    """
    if "since" not in state:
        _graph_token(cfg)  # Zugang prüfen, Startpunkt merken
        start = _stamp(_now())
        return [], {"since": start, "floor": start, "recent": {}}
    since = state["since"]
    floor = state.get("floor") or since   # Stand aus einer Version vor 2.8.2: der erste Abruf sucht wie bisher ab "since"
    recent = dict(state.get("recent") or {})
    legacy = "seen" not in state and "recent" not in state  # Stand vor 1.28: was bis "since" einging, gilt als gelesen
    for key in state.get("seen") or []:
        recent.setdefault(key, since)
    lower = max(floor, _minus(since, OVERLAP_MINUTES))
    raw = _graph_messages(cfg, {
        "$filter": f"receivedDateTime ge {lower}",
        "$orderby": "receivedDateTime asc",
        "$top": str(PAGE_SIZE),
        "$select": "id,internetMessageId,subject,from,bodyPreview,receivedDateTime,hasAttachments",
    }, limit=MAX_PER_POLL + len(recent))
    newest, messages = since, []
    for item in raw:
        received = item.get("receivedDateTime", "")
        key = item.get("internetMessageId") or item["id"]
        if key in recent or (received and received < lower):
            continue
        if legacy and received <= since:
            recent[key] = received
            continue
        if len(messages) >= MAX_PER_POLL:
            break  # der Rest kommt beim nächsten Abruf
        ts = dt.datetime.fromisoformat(received.replace("Z", "+00:00")) if received else _now()
        messages.append({
            "id": key,
            "from": ((item.get("from") or {}).get("emailAddress") or {}).get("address", ""),
            "subject": item.get("subject") or "",
            "body": _graph_body(cfg, item),
            "date": received, "ts": ts, "attachments": _lazy_graph(cfg, item),
        })
        recent[key] = received or since
        if received and received > newest:
            newest = received
    cutoff = _minus(newest, OVERLAP_MINUTES)
    recent = dict(sorted(((k, v) for k, v in recent.items() if v >= cutoff), key=lambda kv: kv[1])[-1000:])
    return messages, {"since": newest, "floor": floor, "recent": recent}


def _naive_utc(value: dt.datetime) -> dt.datetime:
    value = value.replace(tzinfo=dt.timezone.utc) if value.tzinfo is None else value.astimezone(dt.timezone.utc)
    return value.replace(tzinfo=None)


def test_m365(cfg: dict, count: int = PREVIEW_COUNT) -> dict:
    """Verbindungstest: liefert die neuesten Nachrichten des Ordners zur Kontrolle."""
    raw = _graph_messages(cfg, {"$top": str(count), "$orderby": "receivedDateTime desc",
                                "$select": "id,subject,from,receivedDateTime,bodyPreview"}, limit=count)
    items = []
    for item in raw:
        received = item.get("receivedDateTime", "")
        items.append({
            "ts": _naive_utc(dt.datetime.fromisoformat(received.replace("Z", "+00:00"))) if received else None,
            "from": ((item.get("from") or {}).get("emailAddress") or {}).get("address", ""),
            "subject": item.get("subject") or "", "preview": (item.get("bodyPreview") or "")[:200],
            "ref": item.get("id", ""),
        })
    return {"message": "Verbindung in Ordnung, Anmeldung und Ordner erreichbar.", "items": items}


# ---------- IMAP ----------

def _imap_connect(cfg: dict) -> imaplib.IMAP4:
    host, port = cfg["host"], int(cfg.get("port") or 993)
    if (cfg.get("security") or "ssl") == "ssl":
        conn = imaplib.IMAP4_SSL(host, port, timeout=TIMEOUT)
    else:
        conn = imaplib.IMAP4(host, port, timeout=TIMEOUT)
        conn.starttls()
    conn.login(cfg["username"], cfg.get("password", ""))
    status, _ = conn.select(cfg.get("folder") or "INBOX", readonly=True)
    if status != "OK":
        raise RuntimeError("IMAP-Ordner nicht gefunden.")
    return conn


def _imap_uids(conn: imaplib.IMAP4, criteria: str) -> list[int]:
    status, data = conn.uid("search", None, criteria)
    if status != "OK":
        raise RuntimeError("IMAP-Suche fehlgeschlagen.")
    return sorted(int(u) for u in (data[0] or b"").split())


def _parse_mail(raw: bytes) -> tuple[str, str, str, dt.datetime]:
    """Zerlegt eine Roh-Mail in Absender, Betreff, Text und Zeitpunkt (UTC)."""
    mail = email.message_from_bytes(raw, policy=policy.default)
    part = mail.get_body(preferencelist=("plain", "html"))
    body = part.get_content() if part else ""
    if part and part.get_content_type() == "text/html":
        body = html_to_text(body)
    try:
        ts = parsedate_to_datetime(str(mail["Date"]))
        ts = ts.replace(tzinfo=dt.timezone.utc) if ts.tzinfo is None else ts.astimezone(dt.timezone.utc)
    except (TypeError, ValueError):
        ts = _now()
    return parseaddr(str(mail.get("From", "")))[1], str(mail.get("Subject", "")), str(body).strip(), ts


# ---------- Anhänge ----------
# Ein Anhang ist ein dict mit name, type, size und inline; die Daten stehen in "data" (bytes) oder werden über "fetch"
# erst bei Bedarf geholt (Microsoft 365), damit nur übertragen wird, was eine Regel wirklich mitschicken soll.

def mail_attachments(raw: bytes) -> list[dict]:
    """Die Dateianhänge einer Roh-Mail (IMAP). Eingebettete Bilder, etwa Logos in der Signatur, gelten als inline."""
    mail = email.message_from_bytes(raw, policy=policy.default)
    found = []
    for part in mail.iter_attachments():
        name = part.get_filename()
        if not name or part.get_content_maintype() == "multipart" or part.get_content_type() == "message/rfc822":
            continue
        data = part.get_payload(decode=True) or b""
        inline = part.get_content_disposition() == "inline" or bool(part.get("Content-ID") and part.get_content_maintype() == "image")
        found.append({"name": str(name)[:200], "type": part.get_content_type(), "size": len(data), "inline": inline,
                      "data": data if len(data) <= ATTACH_MAX_BYTES else None})
    return found


def _graph_attachments(cfg: dict, graph_id: str) -> list[dict]:
    """Liste der Dateianhänge einer Nachricht in Microsoft 365, ohne Inhalt; der Inhalt wird je Anhang nachgeladen."""
    headers = {"Authorization": f"Bearer {_graph_token(cfg)}"}
    base = f"{GRAPH}/users/{cfg['mailbox']}/messages/{quote(graph_id, safe='')}/attachments"
    resp = _request("GET", base, params={"$select": "id,name,contentType,size,isInline"}, headers=headers)
    if resp.status_code != 200:
        raise _graph_error(cfg, resp)
    found = []
    for item in resp.json().get("value", []):
        if item.get("@odata.type", "#microsoft.graph.fileAttachment") != "#microsoft.graph.fileAttachment":
            continue  # angehängte Mails und Verweise auf OneDrive sind keine Dateien
        def fetch(aid=item["id"]) -> bytes:
            got = _request("GET", f"{base}/{quote(aid, safe='')}", headers={"Authorization": f"Bearer {_graph_token(cfg)}"})
            if got.status_code != 200:
                raise _graph_error(cfg, got)
            return base64.b64decode(got.json().get("contentBytes") or "")
        found.append({"name": (item.get("name") or "Anhang")[:200], "type": item.get("contentType") or "application/octet-stream",
                      "size": int(item.get("size") or 0), "inline": bool(item.get("isInline")), "fetch": fetch})
    return found


def _lazy_graph(cfg: dict, item: dict):
    """Anhänge einer Graph-Nachricht erst bei Bedarf abfragen; ohne Anhänge gar nicht."""
    if not item.get("hasAttachments"):
        return []
    graph_id = item["id"]
    return lambda: _graph_attachments(cfg, graph_id)


def attachments_of(msg: dict) -> list[dict]:
    """Die Anhänge einer Nachricht. Bei Microsoft 365 wird die Liste beim ersten Aufruf geholt und gemerkt."""
    found = msg.get("attachments") or []
    if callable(found):
        found = found()
        msg["attachments"] = found
    return found


def attachment_bytes(item: dict) -> bytes:
    if item.get("data") is None and item.get("fetch"):
        item["data"] = item["fetch"]()
    return item.get("data") or b""


def poll_imap(cfg: dict, state: dict) -> tuple[list[dict], dict]:
    conn = _imap_connect(cfg)
    try:
        validity = (conn.response("UIDVALIDITY")[1] or [b"0"])[0]
        validity = validity.decode() if isinstance(validity, bytes) else str(validity)
        rewind = None
        if state.get("rewind"):
            # Zurückgesetzt: einmalig alles ab dem gewählten Zeitpunkt erneut lesen, danach normal weiter
            rewind = dt.datetime.fromisoformat(state["rewind"].replace("Z", "+00:00"))
            day = rewind - dt.timedelta(days=1)  # IMAP sucht nur tagesgenau und in Serverzeit, daher großzügig
            everything = _imap_uids(conn, "ALL")
            uids = _imap_uids(conn, f"SINCE {day.day:02d}-{_MONTHS[day.month - 1]}-{day.year}")[-MAX_PER_POLL:]
            last = everything[-1] if everything else 0
        elif state.get("uidvalidity") != validity or "last_uid" not in state:
            uids = _imap_uids(conn, "ALL")
            return [], {"uidvalidity": validity, "last_uid": uids[-1] if uids else 0}
        else:
            last = int(state["last_uid"])
            uids = [u for u in _imap_uids(conn, f"UID {last + 1}:*") if u > last][:MAX_PER_POLL]
        messages = []
        for uid in uids:
            status, data = conn.uid("fetch", str(uid), "(BODY.PEEK[])")
            last = max(last, uid)
            if status != "OK" or not data or not isinstance(data[0], tuple):
                continue
            sender, subject, body, ts = _parse_mail(data[0][1])
            if rewind is not None and ts < rewind:
                continue
            messages.append({"id": f"{validity}:{uid}", "from": sender, "subject": subject, "body": body,
                             "date": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "ts": ts, "attachments": mail_attachments(data[0][1])})
        return messages, {"uidvalidity": validity, "last_uid": last}
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def test_imap(cfg: dict) -> dict:
    """Verbindungstest: liefert Absender, Betreff und Datum der neuesten Nachrichten."""
    conn = _imap_connect(cfg)
    items = []
    try:
        for uid in reversed(_imap_uids(conn, "ALL")[-PREVIEW_COUNT:]):
            status, data = conn.uid("fetch", str(uid), "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            if status != "OK" or not data or not isinstance(data[0], tuple):
                continue
            mail = email.message_from_bytes(data[0][1], policy=policy.default)
            try:
                ts = _naive_utc(parsedate_to_datetime(str(mail["Date"])))
            except (TypeError, ValueError):
                ts = None
            items.append({"ts": ts, "from": parseaddr(str(mail.get("From", "")))[1],
                          "subject": str(mail.get("Subject", "")), "preview": "", "ref": str(uid)})
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    return {"message": "Verbindung in Ordnung, Anmeldung und Ordner erreichbar.", "items": items}


def fetch_m365(cfg: dict, ref: str) -> dict:
    """Holt eine einzelne Nachricht vollständig, als Vorlage für einen Regelvorschlag."""
    headers = {"Authorization": f"Bearer {_graph_token(cfg)}", "Prefer": 'outlook.body-content-type="text"'}
    resp = _request("GET", f"{GRAPH}/users/{cfg['mailbox']}/messages/{quote(ref, safe='')}",
                     params={"$select": "id,internetMessageId,subject,from,body,receivedDateTime,hasAttachments"}, headers=headers)
    if resp.status_code != 200:
        raise RuntimeError(f"Graph-Fehler {resp.status_code} beim Laden der Nachricht.")
    item = resp.json()
    return {"id": item.get("internetMessageId") or ref, "date": item.get("receivedDateTime", ""),
            "from": ((item.get("from") or {}).get("emailAddress") or {}).get("address", ""),
            "subject": item.get("subject") or "", "body": ((item.get("body") or {}).get("content") or "").strip(),
            "attachments": _lazy_graph(cfg, dict(item, id=item.get("id") or ref))}


def fetch_imap(cfg: dict, ref: str) -> dict:
    if not ref.isdigit():
        raise RuntimeError("Ungültige Nachrichtenkennung.")
    conn = _imap_connect(cfg)
    try:
        status, data = conn.uid("fetch", ref, "(BODY.PEEK[])")
        if status != "OK" or not data or not isinstance(data[0], tuple):
            raise RuntimeError("Nachricht nicht mehr vorhanden.")
        sender, subject, body, ts = _parse_mail(data[0][1])
        validity = (conn.response("UIDVALIDITY")[1] or [b"0"])[0]
        validity = validity.decode() if isinstance(validity, bytes) else str(validity)
        return {"id": f"{validity}:{ref}", "date": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "from": sender, "subject": subject, "body": body,
                "attachments": mail_attachments(data[0][1])}
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def recent_m365(cfg: dict, count: int) -> list[dict]:
    """Die neuesten Nachrichten mit vollem Text, um eine Regel gegen echte Eingänge zu prüfen."""
    raw = _graph_messages(cfg, {"$top": str(count), "$orderby": "receivedDateTime desc",
                                "$select": "id,subject,from,receivedDateTime,bodyPreview,hasAttachments"}, limit=count)
    result = []
    for item in raw:
        received = item.get("receivedDateTime", "")
        result.append({"from": ((item.get("from") or {}).get("emailAddress") or {}).get("address", ""), "subject": item.get("subject") or "",
                       "body": _graph_body(cfg, item), "date": received, "ref": item.get("id", ""), "attachments": _lazy_graph(cfg, item),
                       "ts": _naive_utc(dt.datetime.fromisoformat(received.replace("Z", "+00:00"))) if received else None})
    return result


def recent_imap(cfg: dict, count: int) -> list[dict]:
    conn = _imap_connect(cfg)
    result = []
    try:
        for uid in reversed(_imap_uids(conn, "ALL")[-count:]):
            status, data = conn.uid("fetch", str(uid), "(BODY.PEEK[])")
            if status != "OK" or not data or not isinstance(data[0], tuple):
                continue
            sender, subject, body, ts = _parse_mail(data[0][1])
            result.append({"from": sender, "subject": subject, "body": body, "date": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "ts": _naive_utc(ts),
                           "ref": str(uid), "attachments": mail_attachments(data[0][1])})
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    return result


def listing(kind: str, cfg: dict, count: int) -> dict:
    """Die neuesten Nachrichten ohne Text; count wird beachtet, wo die Quelle es unterstützt."""
    try:
        return TESTERS[kind](cfg, count)
    except TypeError:
        return TESTERS[kind](cfg)


RECENT = {"m365": recent_m365, "imap": recent_imap}
FETCHERS = {"m365": fetch_m365, "imap": fetch_imap}
POLLERS = {"m365": poll_m365, "imap": poll_imap}
TESTERS = {"m365": test_m365, "imap": test_imap}
