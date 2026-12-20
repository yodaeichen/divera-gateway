"""Web-Oberfläche und Webhook-Eingang."""
import asyncio
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import db as m
from . import access, backup, events, mailer, notify, uploads, push, rules, sources, suggest, syslog, worker
from . import security as sec
from .version import VERSION

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
for _name in ("httpx", "httpx2", "httpcore"):  # sonst landen Accesskeys aus URLs im Log
    logging.getLogger(_name).setLevel(logging.WARNING)
log = logging.getLogger("gateway")

BASE = os.path.dirname(__file__)
TZ = ZoneInfo(os.environ.get("TZ", "Europe/Berlin"))
SOURCE_TYPES = {"m365": "Microsoft 365", "imap": "IMAP", "webhook": "Webhook"}
MAX_WEBHOOK_BYTES = 256 * 1024


@asynccontextmanager
async def lifespan(_app):
    m.init_db()
    with m.SessionLocal() as db:
        if not db.scalar(select(func.count(m.User.id))):
            password = os.environ.get("ADMIN_PASSWORD", "")
            if len(password) < 12:
                raise RuntimeError("ADMIN_PASSWORD fehlt oder ist kürzer als 12 Zeichen (siehe .env.example).")
            db.add(m.User(username=os.environ.get("ADMIN_USER", "admin"), password_hash=sec.hash_password(password)))
            db.commit()
            log.info("Erster Benutzer wurde angelegt.")
    log.info("DIVERA Gateway %s gestartet.", VERSION)
    syslog.record("info", "System", f"DIVERA Gateway {VERSION} gestartet")
    task = asyncio.create_task(worker.loop())
    yield
    task.cancel()


app = FastAPI(title="DIVERA Gateway", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=sec.SESSION_SECRET, session_cookie="gw_session", same_site="lax",
                   https_only=os.environ.get("COOKIE_SECURE", "true").lower() == "true", max_age=12 * 3600)
app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE, "templates"))
templates.env.globals["version"] = VERSION
templates.env.globals["attach_modes"] = rules.ATTACH_MODES
templates.env.globals["attach_limits"] = {"count": rules.ATTACH_MAX_COUNT, "mb": round(rules.ATTACH_MAX_BYTES / 1024 / 1024, 1)}
templates.env.filters["localtime"] = lambda value: (
    value.replace(tzinfo=dt.timezone.utc).astimezone(TZ).strftime("%d.%m.%Y %H:%M:%S") if value else "nie")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
    return response


class LoginRequired(Exception):
    pass


@app.exception_handler(LoginRequired)
async def _login_required(_request, _exc):
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(access.Denied)
async def _denied(request: Request, exc: access.Denied):
    syslog.record("warnung", "Berechtigung", f"Zugriff verweigert: {request.method} {request.url.path}", exc.message, actor=who(request))
    if request.url.path == "/rules/preview":
        return JSONResponse({"detail": exc.message}, status_code=403)
    response = templates.TemplateResponse(request, "denied.html", {"message": exc.message, "user": None, "flash": None, "csrf": ""})
    response.status_code = 403
    return response


def get_db():
    with m.SessionLocal() as db:
        yield db


def current_user(request: Request, db: Session = Depends(get_db)) -> m.User:
    uid = request.session.get("uid")
    user = db.get(m.User, uid) if uid else None
    if not user or not hmac.compare_digest(str(request.session.get("pw", "")), sec.session_stamp(user.password_hash)):
        raise LoginRequired()
    now = m.utcnow()
    if user.last_seen is None or (now - user.last_seen).total_seconds() > 60:  # höchstens einmal je Minute schreiben
        user.last_seen = now
        db.commit()
    return user


def csrf_token(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return request.session["csrf"]


async def read_form(request: Request):
    form = await request.form()
    if not hmac.compare_digest(str(form.get("csrf", "")), request.session.get("csrf", "-")):
        raise HTTPException(403, "Ungültiges Formular-Token. Bitte Seite neu laden.")
    return form


def flash(request: Request, text: str, kind: str = "ok"):
    request.session["flash"] = [kind, text]


def who(request: Request) -> str:
    """Benutzername zur laufenden Sitzung, für das Systemprotokoll."""
    uid = request.session.get("uid") if "session" in request.scope else None
    if not uid:
        return ""
    try:
        with m.LogSession() as db:
            found = db.get(m.User, uid)
            return found.username if found else ""
    except Exception:
        return ""


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unbekannt"


@app.exception_handler(Exception)
async def _unexpected(request: Request, exc: Exception):
    """Unerwartete Fehler landen im Systemprotokoll statt nur im Dienstprotokoll des Servers."""
    log.exception("Unerwarteter Fehler bei %s %s", request.method, request.url.path)
    syslog.record("fehler", "System", f"Unerwarteter Fehler bei {request.method} {request.url.path}", f"{type(exc).__name__}: {exc}", actor=who(request))
    return JSONResponse({"detail": "Interner Fehler. Der Vorfall steht im Systemprotokoll."}, status_code=500)


def allow(*needs: str):
    """Abhängigkeit für Seiten und Aktionen: angemeldet und mit den genannten Rechten, z. B. allow("rules:2", "send")."""
    def dependency(request: Request, db: Session = Depends(get_db)) -> m.User:
        user = current_user(request, db)
        access.require(user, *needs)
        return user
    return dependency


def tenant_for(db: Session, user: m.User, tenant_id) -> m.Tenant:
    """Lädt eine Löschgruppe nur, wenn der Benutzer sie sehen darf. Fremde Löschgruppen verhalten sich wie nicht vorhanden."""
    tenant = db.get(m.Tenant, int(tenant_id))
    if tenant is None or not access.allowed(user, tenant.id):
        raise HTTPException(404, "Nicht gefunden")
    return tenant


def source_for(db: Session, user: m.User, source_id) -> m.Source:
    source = need(db.get(m.Source, int(source_id)))
    tenant_for(db, user, source.tenant_id)
    return source


def rule_for(db: Session, user: m.User, rule_id) -> m.Rule:
    rule = need(db.get(m.Rule, int(rule_id)))
    tenant_for(db, user, rule.tenant_id)
    return rule


def visible_tenants(db: Session, user: m.User) -> list[m.Tenant]:
    tenants = db.scalars(select(m.Tenant).order_by(m.Tenant.name)).all()
    return [t for t in tenants if access.allowed(user, t.id)]


def page(request: Request, name: str, user: m.User | None = None, **ctx):
    ctx.update(user=user, csrf=csrf_token(request), flash=request.session.pop("flash", None), types=SOURCE_TYPES,
               perm=access.perms_of(user) if user else {}, sees_all=access.sees_all(user) if user else False)
    return templates.TemplateResponse(request, name, ctx)


def go(url: str):
    return RedirectResponse(url, status_code=303)


def need(obj):
    if obj is None:
        raise HTTPException(404, "Nicht gefunden")
    return obj


def text(form, key: str, limit: int = 300) -> str:
    return str(form.get(key, "")).strip()[:limit]


# ---------- Anmeldung ----------

_failed: dict[str, list[float]] = {}


@app.get("/login")
def login_form(request: Request):
    return page(request, "login.html")


@app.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    form = await read_form(request)
    username = text(form, "username", 80)
    recent = [t for t in _failed.get(username.lower(), []) if time.time() - t < 300]
    if len(recent) >= 5:
        syslog.record("warnung", "Anmeldung", f"Anmeldung für „{username}“ gesperrt nach fünf Fehlversuchen", f"von {client_ip(request)}")
        flash(request, "Zu viele Fehlversuche. Bitte fünf Minuten warten.", "err")
        return go("/login")
    user = db.scalar(select(m.User).where(m.User.username == username))
    stored = user.password_hash if user else sec.hash_password("dummy")
    if not sec.verify_password(str(form.get("password", "")), stored) or not user:
        _failed[username.lower()] = recent + [time.time()]
        syslog.record("warnung", "Anmeldung", f"Fehlgeschlagene Anmeldung als „{username}“",
                      f"von {client_ip(request)}, {'falsches Passwort' if user else 'Benutzer unbekannt'}, Versuch {len(recent) + 1}")
        flash(request, "Benutzername oder Passwort falsch.", "err")
        return go("/login")
    _failed.pop(username.lower(), None)
    user.last_login = user.last_seen = m.utcnow()
    syslog.note(db, "info", "Anmeldung", f"{user.username} hat sich angemeldet", f"von {client_ip(request)}", actor=user.username)
    db.commit()
    request.session.clear()
    request.session["uid"] = user.id
    request.session["pw"] = sec.session_stamp(user.password_hash)
    return go("/")


@app.post("/logout")
async def logout(request: Request, db: Session = Depends(get_db)):
    await read_form(request)
    user = db.get(m.User, request.session.get("uid") or 0)
    if user:
        user.last_seen = None  # gilt sofort als abgemeldet
        syslog.note(db, "info", "Anmeldung", f"{user.username} hat sich abgemeldet", actor=user.username)
        db.commit()
    request.session.clear()
    return go("/login")


# ---------- Übersicht und Löschgruppen ----------

ONLINE_MINUTES = 15
STATUS_LABELS = [("gesendet", "Erfolgreich an DIVERA gesendet"), ("fehler", "Fehlgeschlagen"), ("test", "Nur Testmodus (nicht gesendet)"),
                 ("ignoriert", "Keine Regel hat gepasst"), ("veraltet", "Älter als das eingestellte Höchstalter")]


def admin_overview(db: Session, now: dt.datetime) -> dict:
    """Für Benutzer mit Rechteverwaltung: wer angemeldet ist und wie viele Meldungen erfolgreich oder fehlgeschlagen sind."""
    limit = now - dt.timedelta(minutes=ONLINE_MINUTES)
    people = [{"name": u.username, "role": access.role_of(u), "last_seen": u.last_seen, "last_login": u.last_login,
               "online": bool(u.last_seen and u.last_seen >= limit)}
              for u in db.scalars(select(m.User).order_by(m.User.username))]
    people.sort(key=lambda p: (not p["online"], p["name"].lower()))

    def counts(since: dt.datetime | None) -> dict:
        query = select(m.Log.status, func.count(m.Log.id)).group_by(m.Log.status)
        if since:
            query = query.where(m.Log.ts >= since)
        return dict(db.execute(query).all())

    windows = [("letzte 24 Stunden", counts(now - dt.timedelta(hours=24))), ("letzte 7 Tage", counts(now - dt.timedelta(days=7))),
               (f"gesamt (Protokoll reicht {worker.LOG_DAYS} Tage zurück)", counts(None))]
    per_tenant: dict[str, dict] = {}
    week = select(m.Log.tenant_name, m.Log.status, func.count(m.Log.id)).where(m.Log.ts >= now - dt.timedelta(days=7)) \
        .group_by(m.Log.tenant_name, m.Log.status)
    for name, status, number in db.execute(week).all():
        per_tenant.setdefault(name or "ohne Löschgruppe", {})[status] = number
    system_errors = db.scalar(select(func.count(m.SystemEvent.id)).where(m.SystemEvent.level == "fehler", m.SystemEvent.ts >= now - dt.timedelta(hours=24)))
    return {"people": people, "online": sum(1 for p in people if p["online"]), "windows": windows, "system_errors": system_errors,
            "per_tenant": sorted(per_tenant.items()), "labels": STATUS_LABELS, "minutes": ONLINE_MINUTES}


def poll_schedule(tenants: list[m.Tenant], now: dt.datetime) -> dict:
    schedule = {}
    for tenant in tenants:  # letzter und nächster Abruf je Löschgruppe, über alle aktiven Postfächer
        pollable = [s for s in tenant.sources if s.active and s.type in sources.POLLERS]
        polled = [s.last_poll for s in pollable if s.last_poll]
        info = {"last": max(polled) if polled else None, "next": None, "due": False, "interval": None}
        if tenant.active and pollable:
            upcoming = [s.last_poll + dt.timedelta(seconds=s.poll_interval) if s.last_poll else now for s in pollable]
            info.update(next=min(upcoming), due=min(upcoming) <= now, interval=min(s.poll_interval for s in pollable))
        schedule[tenant.id] = info
    return schedule


@app.get("/")
def home(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    """Startseite: zeigt jedem Benutzer das, was er nach seinen Rechten tun und sehen darf."""
    tenants, now, perms = visible_tenants(db, user), m.utcnow(), access.perms_of(user)
    recent = []
    if perms["logs"] and tenants:
        recent = db.scalars(select(m.Log).where(m.Log.tenant_id.in_([t.id for t in tenants]), m.Log.status.in_(("gesendet", "fehler", "test")))
                            .order_by(m.Log.id.desc()).limit(5)).all()
    admin = admin_overview(db, now) if perms["users"] == 2 else None
    return page(request, "home.html", user, tenants=tenants, schedule=poll_schedule(tenants, now), recent=recent, admin=admin,
                role=access.role_of(user), alerts=notify.chosen(user))


@app.get("/tenants")
def dashboard(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    tenants = visible_tenants(db, user)
    return page(request, "dashboard.html", user, tenants=tenants, schedule=poll_schedule(tenants, m.utcnow()))


@app.get("/tenants/new")
def tenant_new(request: Request, user: m.User = Depends(allow("tenants:2"))):
    if not access.sees_all(user):
        raise access.Denied("Neue Löschgruppen kann nur anlegen, wer alle Löschgruppen sehen darf.")
    return page(request, "tenant_form.html", user, tenant=None)


@app.get("/tenants/{tid}")
def tenant_view(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    tenant = tenant_for(db, user, tid)
    since = {}  # ab wann ein Microsoft-365-Postfach Nachrichten berücksichtigt
    for source in tenant.sources:
        stamp = json.loads(source.state or "{}").get("since") if source.type == "m365" else None
        if stamp:
            try:
                since[source.id] = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(dt.timezone.utc).replace(tzinfo=None)
            except ValueError:
                pass
    return page(request, "tenant.html", user, tenant=tenant, base_url=str(request.base_url), directory=directory_of(tenant), since=since)


@app.get("/tenants/{tid}/edit")
def tenant_edit(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("tenants:2"))):
    return page(request, "tenant_form.html", user, tenant=tenant_for(db, user, tid))


@app.post("/tenants/save")
async def tenant_save(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("tenants:2"))):
    form = await read_form(request)
    if not form.get("id") and not access.sees_all(user):
        raise access.Denied("Neue Löschgruppen kann nur anlegen, wer alle Löschgruppen sehen darf.")
    tenant = tenant_for(db, user, int(form["id"])) if form.get("id") else m.Tenant()
    was_new, was_test, was_active = tenant.id is None, tenant.test_mode, tenant.active
    tenant.name = text(form, "name", 120) or "Unbenannt"
    tenant.active = "active" in form
    tenant.test_mode = "test_mode" in form
    if text(form, "accesskey"):
        tenant.accesskey_enc = sec.encrypt(text(form, "accesskey"))
    if text(form, "accesskey_user"):
        tenant.accesskey_user_enc = sec.encrypt(text(form, "accesskey_user"))
    if "accesskey_user_clear" in form:
        tenant.accesskey_user_enc = ""
    db.add(tenant)
    db.flush()
    changes = []
    if was_new:
        changes.append("angelegt")
    elif was_test != tenant.test_mode:
        changes.append("Testmodus eingeschaltet" if tenant.test_mode else "Testmodus ausgeschaltet: ab jetzt wird an DIVERA gesendet")
    if not was_new and was_active != tenant.active:
        changes.append("aktiviert" if tenant.active else "deaktiviert")
    if text(form, "accesskey") or text(form, "accesskey_user") or "accesskey_user_clear" in form:
        changes.append("Accesskey geändert")
    syslog.note(db, "warnung" if any("ausgeschaltet" in c for c in changes) else "info", "Löschgruppe",
                f"Löschgruppe „{tenant.name}“: " + (", ".join(changes) or "gespeichert"), tenant=tenant, actor=user.username)
    db.commit()
    flash(request, "Löschgruppe gespeichert.")
    return go(f"/tenants/{tenant.id}")


@app.post("/tenants/{tid}/keycheck")
async def tenant_keycheck(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("tenants:2"))):
    """Prüft beide hinterlegten Schlüssel lesend gegen DIVERA und zeigt, was sie dürfen."""
    await read_form(request)
    tenant = tenant_for(db, user, tid)
    checks = []
    for label, enc in (("Alarm-Accesskey der Einheit", tenant.accesskey_enc), ("Persönlicher Accesskey", tenant.accesskey_user_enc)):
        if not enc:
            checks.append({"label": label, "missing": True})
            continue
        key = sec.decrypt(enc)
        result = await asyncio.to_thread(rules.check_key, key)
        result.update(label=label, missing=False, length=len(key), spaces=key != key.strip())
        checks.append(result)
        if not result["ok"]:
            syslog.record("fehler", "DIVERA", f"Schlüsselprüfung: {label} wurde abgelehnt", f"HTTP {result['status']}: {result['info']}",
                          tenant=tenant, actor=user.username)
    return page(request, "tenant.html", user, tenant=tenant, base_url=str(request.base_url), directory=directory_of(tenant),
                since={}, checks=checks)


@app.post("/tenants/{tid}/directory")
async def tenant_directory(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("tenants:2"))):
    """Lädt Personen und Gruppen der Einheit aus DIVERA für die Empfängerauswahl in Regeln."""
    await read_form(request)
    tenant = tenant_for(db, user, tid)
    try:
        directory = await asyncio.to_thread(rules.fetch_directory, rules.key_for(tenant))
    except Exception as exc:
        syslog.record("fehler", "DIVERA", "Empfängerliste konnte nicht aus DIVERA geladen werden", str(exc), tenant=tenant, actor=user.username)
        flash(request, f"Empfänger konnten nicht geladen werden: {str(exc)[:300]}", "err")
        return go(f"/tenants/{tid}")
    tenant.directory, tenant.directory_ts = json.dumps(directory, ensure_ascii=False), m.utcnow()
    db.commit()
    flash(request, f"{len(directory['persons'])} Personen und {len(directory['groups'])} Gruppen aus DIVERA geladen.")
    return go(f"/tenants/{tid}")


@app.post("/tenants/{tid}/poll")
async def tenant_poll(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    """Fragt alle Postfächer einer Löschgruppe sofort ab, ohne auf das Intervall zu warten."""
    form = await read_form(request)
    tenant = tenant_for(db, user, tid)
    back = {"home": "/", "list": "/tenants"}.get(str(form.get("back")), f"/tenants/{tid}")
    pollable = [s for s in tenant.sources if s.active and s.type in sources.POLLERS]
    if not tenant.active:
        flash(request, f"{tenant.name} ist inaktiv und wird nicht abgerufen.", "err")
    elif not pollable:
        flash(request, f"{tenant.name} hat keine aktiven Postfächer. Webhooks kommen von selbst an.", "err")
    else:
        results = await asyncio.gather(*(asyncio.to_thread(worker.run_source, s.id) for s in pollable))
        new = sum(r["new"] for r in results)
        hint = "" if new else (" Automatisch verarbeitet werden nur Nachrichten, die nach dem Anlegen oder letzten Speichern der Quelle "
                               "eingegangen sind. Ältere kannst du über „Verbindung testen“ einzeln verarbeiten.")
        failed = [s.name for s, r in zip(pollable, results) if r["error"]]
        text_ = f"{tenant.name}: {len(pollable)} {'Postfach' if len(pollable) == 1 else 'Postfächer'} abgerufen, " \
                f"{new} neue {'Nachricht' if new == 1 else 'Nachrichten'}."
        if failed:
            text_ += " Fehler bei: " + ", ".join(failed) + "."
        flash(request, text_ + ("" if failed else hint), "err" if failed else "ok")
    return go(back)


@app.post("/tenants/{tid}/delete")
async def tenant_delete(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("tenants:2"))):
    await read_form(request)
    gone = tenant_for(db, user, tid)
    syslog.note(db, "warnung", "Löschgruppe", f"Löschgruppe „{gone.name}“ mit allen Quellen und Regeln gelöscht", actor=user.username)
    db.delete(gone)
    db.commit()
    flash(request, "Löschgruppe gelöscht.")
    return go("/tenants")


# ---------- Meldung von Hand senden (ohne Regel) ----------

def manual_rule(form, tenant: m.Tenant) -> m.Rule:
    """Baut aus dem Formular eine Regel nur im Speicher, damit dieselbe Sendelogik wie im Betrieb greift."""
    return m.Rule(tenant_id=tenant.id, name="Meldung von Hand", active=True, kind="alarm" if form.get("kind") == "alarm" else "news",
                  push=True, priority="priority" in form, ric=text(form, "ric", 300),
                  ucr_ids=",".join(rules.id_list(form.getlist("ucr")))[:1000], group_ids=",".join(rules.id_list(form.getlist("grp")))[:1000],
                  title_tpl=text(form, "title", 200), text_tpl=str(form.get("text", "")).replace("\r\n", "\n").strip()[:4000],
                  address_tpl=text(form, "address", 300), extra_params="", extract_regex="", match_from="", match_subject="", match_body="")


SEND_MODES = {"alarm": {"path": "/alarms", "one": "Alarm", "many": "Alarme"}, "news": {"path": "/news", "one": "Mitteilung", "many": "Mitteilungen"}}


def send_page(request, user, db, tenant, mode: str = "news", **extra):
    """Seite „Alarme“ oder „Mitteilungen“: Formular zum Senden und die zuletzt von Hand gesendeten Meldungen dieser Art."""
    tenants = visible_tenants(db, user)
    directory = directory_of(tenant) if tenant else {"persons": [], "groups": []}
    extra.setdefault("v", {})
    info = SEND_MODES[mode]
    recent = []
    if tenants:
        scope = [tenant.id] if tenant else [t.id for t in tenants]
        recent = db.scalars(select(m.Log).where(m.Log.source_name == "Meldung von Hand", m.Log.tenant_id.in_(scope),
                                                m.Log.detail.like(info["one"] + " |%")).order_by(m.Log.id.desc()).limit(10)).all()
    return page(request, "send.html", user, tenants=tenants, tenant=tenant, directory=directory, channel_list=rules.CHANNELS,
                mode=mode, info=info, recent=recent, **extra)


def pick_tenant(db: Session, user: m.User, tenant: int | None) -> m.Tenant | None:
    """Die gewählte Löschgruppe; ist nur eine freigegeben, gilt sie ohne Auswahl."""
    tenants = visible_tenants(db, user)
    return tenant_for(db, user, tenant) if tenant else (tenants[0] if len(tenants) == 1 else None)


@app.get("/alarms")
def alarms_view(request: Request, tenant: int | None = None, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    return send_page(request, user, db, pick_tenant(db, user, tenant), mode="alarm")


@app.get("/news")
def news_view(request: Request, tenant: int | None = None, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    return send_page(request, user, db, pick_tenant(db, user, tenant), mode="news")


@app.get("/send")
def send_view(tenant: int | None = None, user: m.User = Depends(allow("send"))):
    """Frühere Adresse der Sendeseite."""
    return go("/news" + (f"?tenant={tenant}" if tenant else ""))


@app.get("/events")
def events_home(request: Request, tenant: int | None = None, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    """Menüpunkt „Termine“: führt zur Löschgruppe oder lässt sie wählen, wenn mehrere freigegeben sind."""
    chosen = pick_tenant(db, user, tenant)
    if chosen:
        return go(f"/tenants/{chosen.id}/events")
    return page(request, "events_home.html", user, tenants=visible_tenants(db, user))


async def collect_uploads(form, user: m.User, kind: str, from_mail: list[dict] | None = None) -> tuple[list[dict], str, str]:
    """Anhänge aus dem Sendeformular: schon abgelegte (Kennzeichen „upload“), neu ausgewählte Dateien und die
    angekreuzten Anhänge einer übernommenen Mail. Gibt die Dateien, das Kennzeichen der Ablage und eine Fehlermeldung zurück."""
    token = text(form, "upload", 80)
    if "drop_files" in form or kind != "news":   # Anhänge gibt es nur bei Mitteilungen
        uploads.remove(token)
        return [], "", ""
    files = uploads.load(token, user.id) if token else []
    fresh = list(from_mail or [])
    for item in form.getlist("files"):
        if not hasattr(item, "read") or not getattr(item, "filename", ""):
            continue
        data = await item.read()
        if not data:
            continue
        if len(data) > rules.ATTACH_MAX_BYTES:
            return files, token, (f"„{uploads.clean_name(item.filename)}“ ist zu groß "
                                  f"(höchstens {round(rules.ATTACH_MAX_BYTES / 1024 / 1024, 1)} MB je Datei).")
        fresh.append({"name": uploads.clean_name(item.filename), "type": getattr(item, "content_type", "") or "application/octet-stream",
                      "data": data})
    if not fresh:
        return files, token if files else "", ""
    if len(files) + len(fresh) > rules.ATTACH_MAX_COUNT:
        return files, token, f"Höchstens {rules.ATTACH_MAX_COUNT} Anhänge je Mitteilung."
    combined = [{"name": f["name"], "type": f["type"], "data": f["data"]} for f in files] + fresh
    uploads.remove(token)
    token = uploads.save(combined, user.id)
    return uploads.load(token, user.id), token, ""


MAIL_PICK_COUNT = 15


def mail_sources(tenant: m.Tenant) -> list[m.Source]:
    return [s for s in tenant.sources if s.active and s.type in sources.RECENT]


async def mail_attachments_for(db: Session, user: m.User, tenant: m.Tenant, form) -> tuple[list[dict], str]:
    """Holt die angekreuzten Anhänge der übernommenen Mail. Gibt Dateien und eine Fehlermeldung zurück."""
    if access.perms_of(user)["sources"] < 1:
        raise access.Denied("Mails der Postfächer darf nur sehen, wer Quellen sehen darf.")
    source = source_for(db, user, text(form, "mail_src", 20) or 0)
    if source.tenant_id != tenant.id or source.type not in sources.FETCHERS:
        raise HTTPException(400, "Quelle passt nicht zur Löschgruppe")
    wanted = {int(i) for i in form.getlist("mail_att") if str(i).isdigit()}

    def load() -> list[dict]:
        msg = sources.FETCHERS[source.type](source.config, text(form, "mail_ref", 600))
        chosen, _ = rules.choose_attachments("all", sources.attachments_of(msg))
        picked = [item for number, item in enumerate(chosen) if number in wanted]
        return [{"name": uploads.clean_name(item["name"]), "type": item["type"], "data": sources.attachment_bytes(item)} for item in picked]
    try:
        return await asyncio.to_thread(load), ""
    except Exception as exc:
        return [], f"Die Anhänge der Mail konnten nicht geladen werden ({type(exc).__name__}: {str(exc)[:200]})."


def tidy_body(body: str) -> str:
    """Mailtext für eine Mitteilung: ohne überflüssige Leerzeilen und auf die Länge begrenzt, die DIVERA annimmt."""
    body = re.sub(r"[ \t]+\n", "\n", (body or "").replace("\r\n", "\n"))
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    return body if len(body) <= rules.LIMITS["text"] else body[:rules.LIMITS["text"] - 1].rstrip() + "…"


def short_title(subject: str) -> str:
    """Betreff als Stichwort; ist er zu lang, endet das Stichwort an einer Wortgrenze statt mitten im Wort."""
    limit = rules.LIMITS["title"]
    if len(subject) <= limit:
        return subject
    cut = subject[:limit]
    if subject[limit] not in " ,;:)" and cut.rfind(" ") > limit // 2:
        cut = cut[:cut.rfind(" ")]
    return cut.rstrip(" ,;:-(")


@app.get("/news/mails")
async def news_mails(request: Request, tenant: int, db: Session = Depends(get_db), user: m.User = Depends(allow("send", "sources:1"))):
    """Die letzten Mails aller Postfächer einer Löschgruppe, zum Übernehmen in eine Mitteilung."""
    chosen = tenant_for(db, user, tenant)
    mails, problems = [], []
    for source in mail_sources(chosen):
        try:
            listing = await asyncio.to_thread(sources.listing, source.type, source.config, MAIL_PICK_COUNT)
        except Exception as exc:
            problems.append(f"„{source.name}“: {type(exc).__name__}: {str(exc)[:160]}")
            continue
        mails += [dict(item, source_id=source.id, source=source.name) for item in listing.get("items", [])]
    mails.sort(key=lambda item: item.get("ts") or dt.datetime.min, reverse=True)
    if not mail_sources(chosen):
        problems.append("Diese Löschgruppe hat kein aktives Postfach als Quelle.")
    return send_page(request, user, db, chosen, mode="news", mails=mails[:MAIL_PICK_COUNT], mail_problems=problems)


@app.post("/news/from-mail")
async def news_from_mail(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send", "sources:1"))):
    """Übernimmt eine Mail in das Formular für eine Mitteilung. Gesendet wird erst nach Bearbeiten und Bestätigen."""
    form = await read_form(request)
    tenant = tenant_for(db, user, int(form.get("tenant_id") or 0))
    source = source_for(db, user, form.get("source_id") or 0)
    if source.tenant_id != tenant.id or source.type not in sources.FETCHERS:
        raise HTTPException(400, "Quelle passt nicht zur Löschgruppe")
    ref = text(form, "ref", 600)

    def load():
        msg = sources.FETCHERS[source.type](source.config, ref)
        chosen, skipped = rules.choose_attachments("all", sources.attachments_of(msg))
        return msg, chosen, skipped
    try:
        msg, attached, skipped = await asyncio.to_thread(load)
    except Exception as exc:
        flash(request, f"Die Mail konnte nicht geladen werden ({type(exc).__name__}: {str(exc)[:200]}).", "err")
        return go(f"/news/mails?tenant={tenant.id}")
    subject = rules.clean_subject(msg.get("subject", ""))
    values = {"kind": "news", "notify": "default", "title": short_title(subject), "text": tidy_body(msg.get("body", "")),
              "mail_src": str(source.id), "mail_ref": ref, "mail_subject": (msg.get("subject") or "")[:300], "mail_from": msg.get("from", "")[:200],
              "mail_files": [{"index": n, "name": item["name"], "kb": max(1, item["size"] // 1024)} for n, item in enumerate(attached)],
              "mail_skipped": skipped, "mail_cut": len(subject) > rules.LIMITS["title"] or len(msg.get("body", "")) > rules.LIMITS["text"]}
    return send_page(request, user, db, tenant, mode="news", v=values)


@app.post("/send")
async def send_now(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    """Sendet eine von Hand geschriebene Mitteilung oder einen Alarm. Zwei Schritte: Bestätigungsseite, dann Senden."""
    form = await read_form(request)
    tenant = tenant_for(db, user, int(form.get("tenant_id") or 0))
    rule = manual_rule(form, tenant)
    known = {name for name, _ in rules.CHANNELS}
    channels = [c for c in form.getlist("channel") if c in known] if form.get("notify") == "custom" else None
    mail_files, mail_error = [], ""
    if form.getlist("mail_att") and rule.kind == "news":
        mail_files, mail_error = await mail_attachments_for(db, user, tenant, form)
    files, token, error = await collect_uploads(form, user, rule.kind, mail_files)
    error = error or mail_error
    values = {"kind": rule.kind, "notify": "custom" if channels is not None else "default", "channels": channels or [],
              "priority": rule.priority, "ric": rule.ric,
              "title": rule.title_tpl, "text": rule.text_tpl, "address": rule.address_tpl,
              "ucr": [int(i) for i in rules.id_list(rule.ucr_ids)], "grp": [int(i) for i in rules.id_list(rule.group_ids)],
              "upload": token, "files": [f["name"] for f in files],
              "mail_src": text(form, "mail_src", 20), "mail_ref": text(form, "mail_ref", 600), "mail_subject": text(form, "mail_subject", 300),
              "mail_from": text(form, "mail_from", 200)}
    if error:
        pass
    elif files and not tenant.accesskey_user_enc:
        error = ("Anhänge gehen nur über die neuere DIVERA-Schnittstelle. Dafür fehlt bei dieser Löschgruppe der persönliche Accesskey "
                 "(„Löschgruppe bearbeiten“). Ohne Anhang lässt sich die Mitteilung senden.")
    elif not tenant.active:
        error = "Diese Löschgruppe ist inaktiv."
    elif not rule.title_tpl:
        error = "Bitte ein Stichwort eintragen."
    elif not tenant.accesskey_enc:
        error = "Für diese Löschgruppe ist kein DIVERA-Accesskey hinterlegt."
    mode = rule.kind
    if error or "edit" in form:
        return send_page(request, user, db, tenant, mode=mode, v=values, error=error)
    if files and channels is None:
        channels = ["push"]   # mit Anhang nur über v2: dort werden die Benachrichtigungswege ausdrücklich angegeben
    data = rules.manual(rule, channels)
    if files:
        data["files"] = [f"{f['name']} ({max(1, f['size'] // 1024)} kB)" for f in files]
        if values["notify"] == "default":
            data["plan"]["notes"].insert(0, "Mit Anhang geht die Mitteilung über die neuere DIVERA-Schnittstelle: benachrichtigt wird per "
                                            "Push-Nachricht in der App, eine RIC wird nicht übertragen.")
    directory = directory_of(tenant)
    def names(kind: str, ids: str) -> list[str]:
        lookup = {str(entry["id"]): entry["name"] for entry in directory[kind]}
        return [lookup.get(i, f"ID {i}") for i in rules.id_list(ids)]
    if form.get("confirm") != "ja":
        fields = [(k, v) for k, v in form.multi_items() if k not in ("csrf", "confirm", "edit", "upload", "drop_files", "mail_att") and isinstance(v, str)]
        if token:
            fields.append(("upload", token))
        return page(request, "rule_send_confirm.html", user, tenant=tenant, rule=rule, data=data, fields=fields, manual=True,
                    persons=names("persons", rule.ucr_ids), groups=names("groups", rule.group_ids))
    if files:
        for item in files:
            item["description"] = f"Anhang zur Mitteilung „{rules.title_of(data['payload'])}“"
        ok, detail = await asyncio.to_thread(rules.send_divera, rules.key_for(tenant, data["payload"]), data["payload"], files)
    else:
        ok, detail = await asyncio.to_thread(rules.send_divera, rules.key_for(tenant, data["payload"]), data["payload"])
    detail += rules.refusal_hint(tenant, data["payload"], detail)
    if ok and token:
        uploads.remove(token)
    db.add(m.Log(tenant_id=tenant.id, tenant_name=tenant.name, source_name="Meldung von Hand", rule_name="",
                 sender=user.username, subject=rules.title_of(data["payload"])[:300], status="gesendet" if ok else "fehler",
                 detail=(f"{'Alarm' if rule.kind == 'alarm' else 'Mitteilung'} | {detail} | ausgelöst von {user.username}"
                         + (f" | übernommen aus der Mail „{values['mail_subject']}“ von {values['mail_from']}" if values["mail_ref"] else ""))[:2000]))
    db.commit()
    if ok:
        return send_page(request, user, db, tenant, mode=mode, sent={"kind": rule.kind, "title": rules.title_of(data["payload"]), "detail": detail})
    return send_page(request, user, db, tenant, mode=mode, v=values, error=f"Senden fehlgeschlagen. Antwort von DIVERA: {detail}")


# ---------- Termine aus CSV importieren ----------

def batch_for(db: Session, user: m.User, batch_id: int) -> tuple[m.ImportBatch, m.Tenant]:
    batch = need(db.get(m.ImportBatch, batch_id))
    return batch, tenant_for(db, user, batch.tenant_id)


def mark_rows(db: Session, tenant: m.Tenant, rows: list[dict]) -> dict:
    """Ergänzt jede Zeile um ihren Zustand: neu, schon importiert oder fehlerhaft."""
    known = set(db.scalars(select(m.ImportedEvent.key).where(m.ImportedEvent.tenant_id == tenant.id)))
    counts = {"neu": 0, "vorhanden": 0, "fehler": 0}
    for row in rows:
        row["state"] = "fehler" if row["errors"] else ("vorhanden" if row["key"] in known else "neu")
        counts[row["state"]] += 1
    return counts


@app.get("/tenants/{tid}/events")
def events_view(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    tenant = tenant_for(db, user, tid)
    recent = db.scalars(select(m.ImportedEvent).where(m.ImportedEvent.tenant_id == tid).order_by(m.ImportedEvent.id.desc()).limit(15)).all()
    total = db.scalar(select(func.count(m.ImportedEvent.id)).where(m.ImportedEvent.tenant_id == tid))
    return page(request, "events.html", user, tenant=tenant, tenants=visible_tenants(db, user), recent=recent, total=total, labels=events.LABELS, columns=events.COLUMNS,
                max_rows=events.MAX_ROWS, hours=events.DEFAULT_HOURS)


@app.post("/tenants/{tid}/events/upload")
async def events_upload(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    form = await read_form(request)
    tenant = tenant_for(db, user, tid)
    upload = form.get("file")
    raw = await upload.read() if hasattr(upload, "read") else b""
    if not raw:
        flash(request, "Bitte eine CSV-Datei auswählen.", "err")
        return go(f"/tenants/{tid}/events")
    lookup = {g["name"].lower(): g["id"] for g in directory_of(tenant)["groups"]}
    parsed = events.parse_csv(raw, lookup)
    if parsed["error"]:
        flash(request, parsed["error"], "err")
        return go(f"/tenants/{tid}/events")
    batch = m.ImportBatch(tenant_id=tid, user_id=user.id, filename=str(getattr(upload, "filename", ""))[:200],
                          rows=json.dumps(parsed["rows"], ensure_ascii=False))
    db.add(batch)
    db.commit()
    return go(f"/events/batch/{batch.id}")


def covered_by_file(new_rows: list[dict]) -> dict:
    """Welche Angaben die Datei schon für jeden neuen Termin festlegt; dafür muss in der Maske nichts gewählt werden."""
    return {"all_groups": bool(new_rows) and all(r["group_ids"] for r in new_rows),
            "all_reminder": bool(new_rows) and all(r.get("reminder_ts") for r in new_rows),
            "all_response": bool(new_rows) and all(r.get("response") for r in new_rows)}


def batch_row(batch: m.ImportBatch, line: int) -> tuple[list[dict], dict]:
    rows = json.loads(batch.rows)
    row = next((r for r in rows if r["line"] == line), None)
    if row is None:
        raise HTTPException(404, "Zeile nicht gefunden")
    return rows, row


@app.get("/events/batch/{bid}/row/{line}")
def events_row_view(bid: int, line: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    """Eine Zeile der Vorschau bearbeiten, bevor die Termine angelegt werden."""
    batch, tenant = batch_for(db, user, bid)
    _, row = batch_row(batch, line)
    mark_rows(db, tenant, [row])
    values = events.form_values(row)
    directory = directory_of(tenant)
    chosen = {name.lower() for name in values["groups"]}
    return page(request, "events_row.html", user, tenant=tenant, batch=batch, row=row, v=values, directory=directory, ev=events,
                chosen_groups={g["id"] for g in directory["groups"] if g["name"].lower() in chosen},
                unknown_groups=[n for n in values["groups"] if n.lower() not in {g["name"].lower() for g in directory["groups"]}])


@app.post("/events/batch/{bid}/row/{line}")
async def events_row_save(bid: int, line: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    form = await read_form(request)
    batch, tenant = batch_for(db, user, bid)
    rows, row = batch_row(batch, line)
    if "remove" in form:
        batch.rows = json.dumps([r for r in rows if r["line"] != line], ensure_ascii=False)
        db.commit()
        flash(request, f"Zeile {line} „{row['title'] or 'ohne Titel'}“ entfernt. Sie wird nicht angelegt.")
        return go(f"/events/batch/{bid}")
    groups = {str(g["id"]): g["name"] for g in directory_of(tenant)["groups"]}
    raw = {"title": text(form, "title", 100), "text": text(form, "text", 5000), "address": text(form, "address", 200),
           "date": text(form, "date", 20), "start": text(form, "start", 10), "end": text(form, "end", 10), "enddate": text(form, "enddate", 20),
           "fullday": "ja" if "fullday" in form else "", "id": text(form, "id", 80), "reminder": text(form, "reminder", 20),
           "groups": ";".join(groups[g] for g in form.getlist("grp") if g in groups),
           "response": {"none": "nein", "yesno": "ja", "text": "freitext"}.get(str(form.get("response")), "")}
    lookup = {name.lower(): int(gid) for gid, name in groups.items()}
    fresh = events.parse_row(raw, line, lookup)
    fresh["edited"] = True
    if fresh["key"] and any(r["key"] == fresh["key"] for r in rows if r["line"] != line):
        fresh["errors"].append("ID kommt in der Datei schon in einer anderen Zeile vor")
    batch.rows = json.dumps([fresh if r["line"] == line else r for r in rows], ensure_ascii=False)
    db.commit()
    if fresh["errors"]:
        flash(request, f"Zeile {line} gespeichert, ist aber noch fehlerhaft: {'; '.join(fresh['errors'])}", "err")
    else:
        flash(request, f"Zeile {line} „{fresh['title']}“ geändert.")
    return go(f"/events/batch/{bid}#zeile-{line}")


@app.get("/events/batch/{bid}")
def events_preview(bid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    batch, tenant = batch_for(db, user, bid)
    rows = json.loads(batch.rows)
    counts = mark_rows(db, tenant, rows)
    return page(request, "events_preview.html", user, tenant=tenant, batch=batch, rows=rows, counts=counts,
                directory=directory_of(tenant), own_groups=any(r["group_ids"] for r in rows), results=None, ev=events,
                own_reminder=any(r.get("reminder_ts") for r in rows), own_response=any(r.get("response") for r in rows),
                **covered_by_file([r for r in rows if r.get("state") == "neu"]))


def _import_rows(accesskey: str, rows: list[dict], options: dict) -> list[dict]:
    """Legt die Termine nacheinander in DIVERA an. Bricht ab, sobald DIVERA den Schlüssel ablehnt."""
    results = []
    for row in rows:
        payload = events.build_event(row, options)
        ok, detail = events.send_event(accesskey, payload)
        results.append({"row": row, "ok": ok, "detail": detail, "info": events.summary(row, options, payload)})
        if not ok and re.match(r"HTTP 40[13]\b", detail):
            break
        time.sleep(0.2)
    return results


@app.post("/events/batch/{bid}/import")
async def events_import(bid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("send"))):
    form = await read_form(request)
    batch, tenant = batch_for(db, user, bid)
    rows = json.loads(batch.rows)
    counts = mark_rows(db, tenant, rows)
    todo = [r for r in rows if r["state"] == "neu"]
    audience = form.get("audience") if form.get("audience") in ("groups", "persons") else "all"
    known_channels = {name for name, _ in events.CHANNELS}
    mode = form.get("reminder_mode") if form.get("reminder_mode") in ("fixed", "before") else "none"
    options = {"audience": audience, "channels": [c for c in form.getlist("channel") if c in known_channels],
               "group_ids": [int(i) for i in rules.id_list(form.getlist("grp"))], "ucr_ids": [int(i) for i in rules.id_list(form.getlist("ucr"))],
               "reminder_mode": mode, "reminder_ts": events.stamp(form.get("reminder_at")),
               "reminder_days": int(form.get("reminder_days")) if str(form.get("reminder_days", "")).isdigit() else 1,
               "reminder_time": text(form, "reminder_time", 5) if re.fullmatch(r"\d{2}:\d{2}", text(form, "reminder_time", 5)) else "18:00",
               "reminder_channels": [c for c in form.getlist("reminder_channel") if c in ("push", "mail")],
               "response": form.get("response") if form.get("response") in ("yesno", "text") else "none",
               "response_until": events.stamp(form.get("response_until"))}
    problem = ""
    if not todo:
        problem = "In dieser Datei ist kein neuer Termin zum Anlegen."
    elif audience == "groups" and not options["group_ids"]:
        problem = "Bitte mindestens eine Gruppe ankreuzen oder „alle Mitglieder“ wählen."
    elif audience == "persons" and not options["ucr_ids"]:
        problem = "Bitte mindestens eine Person ankreuzen oder „alle Mitglieder“ wählen."
    elif mode == "fixed" and not options["reminder_ts"]:
        problem = "Für die Erinnerung zu einem festen Zeitpunkt bitte Datum und Uhrzeit wählen."
    elif mode != "none" and not options["reminder_channels"]:
        problem = "Bitte wählen, wie erinnert werden soll (Push oder E-Mail), oder „keine Erinnerung“ wählen."
    if problem:
        flash(request, problem, "err")
        return go(f"/events/batch/{bid}")
    results = await asyncio.to_thread(_import_rows, rules.key_for(tenant), todo, options)
    created = [r for r in results if r["ok"]]
    for item in created:
        db.add(m.ImportedEvent(tenant_id=tenant.id, key=item["row"]["key"], title=item["row"]["title"], when=item["row"]["when"][:60],
                               imported_by=user.username))
    failed = [r for r in results if not r["ok"]]
    skipped = len(todo) - len(results)
    hint = rules.refusal_hint(tenant, {"News": {}}, failed[0]["detail"]) if failed else ""
    db.add(m.Log(tenant_id=tenant.id, tenant_name=tenant.name, source_name="Terminimport", rule_name=batch.filename[:120],
                 sender=user.username, subject=f"{len(created)} Termine angelegt, {len(failed)} fehlgeschlagen",
                 status="gesendet" if created and not failed else ("fehler" if failed else "ignoriert"),
                 detail=(failed[0]["detail"] + hint if failed else "")[:2000]))
    if not failed and not skipped:
        db.delete(batch)  # erledigt; die Datei wird nicht länger aufbewahrt
    db.commit()
    return page(request, "events_preview.html", user, tenant=tenant, batch=batch, rows=rows, counts=counts, directory=directory_of(tenant),
                own_groups=False, own_reminder=False, own_response=False, ev=events, results=results, created=len(created), failed=len(failed), skipped=skipped, hint=hint)


# ---------- Quellen ----------

@app.get("/tenants/{tid}/sources/new")
def source_new(tid: int, request: Request, type: str = "m365", db: Session = Depends(get_db),
               user: m.User = Depends(allow("sources:2"))):
    if type not in SOURCE_TYPES:
        raise HTTPException(400, "Unbekannter Quelltyp")
    return page(request, "source_form.html", user, tenant=tenant_for(db, user, tid), source=None, stype=type, cfg={})


@app.get("/sources/{sid}/edit")
def source_edit(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:2"))):
    source = source_for(db, user, sid)
    cfg = {k: v for k, v in source.config.items() if k not in ("client_secret", "password")}
    return page(request, "source_form.html", user, tenant=source.tenant, source=source, stype=source.type, cfg=cfg)


@app.post("/sources/save")
async def source_save(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:2"))):
    form = await read_form(request)
    if form.get("id"):
        source = source_for(db, user, int(form["id"]))
    else:
        stype = text(form, "type", 20)
        if stype not in SOURCE_TYPES:
            raise HTTPException(400, "Unbekannter Quelltyp")
        source = m.Source(tenant_id=tenant_for(db, user, int(form["tenant_id"])).id, type=stype)
        if stype == "webhook":
            source.webhook_token = secrets.token_urlsafe(32)
    source.name = text(form, "name", 120) or SOURCE_TYPES[source.type]
    source.active = "active" in form
    try:
        source.poll_interval = max(10, min(3600, int(form.get("poll_interval") or 30)))
    except ValueError:
        source.poll_interval = 30
    cfg = source.config if source.config_enc else {}
    plain, secret = {"m365": (("tenant_id", "client_id", "mailbox", "folder"), "client_secret"),
                     "imap": (("host", "port", "security", "username", "folder"), "password"),
                     "webhook": ((), None)}[source.type]
    for key in plain:
        cfg[key] = text(form, "directory_id" if key == "tenant_id" else key)
    if source.type != "webhook":
        cfg["max_age"] = int(form.get("max_age")) if str(form.get("max_age", "")).isdigit() else 0
        delay = str(form.get("send_delay", ""))
        cfg["send_delay"] = min(worker.MAX_SEND_DELAY, int(delay)) if delay.isdigit() else worker.DEFAULT_SEND_DELAY
    if secret and str(form.get(secret, "")):
        cfg[secret] = str(form[secret])
    source.config = cfg
    source.state, source.last_error, source.last_poll = "{}", "", None  # Startpunkt neu setzen
    db.add(source)
    db.commit()
    flash(request, "Quelle gespeichert. Es werden nur Nachrichten ab jetzt verarbeitet.")
    return go(f"/tenants/{source.tenant_id}")


@app.post("/sources/{sid}/test")
async def source_test(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:1"))):
    await read_form(request)
    source = source_for(db, user, sid)
    result, error = None, ""
    if source.type == "webhook":
        result = {"last": json.loads(source.state or "{}").get("last")}
    else:
        try:
            result = await asyncio.to_thread(sources.TESTERS[source.type], source.config)
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
            syslog.record("fehler", "Quelle", f"Verbindungstest von „{source.name}“ fehlgeschlagen", error, tenant=source.tenant, actor=user.username)
    return page(request, "source_test.html", user, tenant=source.tenant, source=source, result=result, error=error,
                base_url=str(request.base_url))


def _process_one(source_id: int, msg: dict) -> int:
    """Verarbeitet eine von Hand ausgewählte Nachricht wie eine neu eingegangene (ohne Altersgrenze)."""
    with m.SessionLocal() as db:
        source = db.get(m.Source, source_id)
        worker.already_processed(db, source.id, msg["id"])  # vormerken, damit der automatische Abruf sie nicht noch einmal nimmt
        return rules.process_message(db, source, msg)


@app.post("/sources/{sid}/process")
async def source_process(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:1", "send"))):
    """Übergibt eine im Verbindungstest gezeigte Nachricht jetzt an die Regeln. Im scharfen Betrieb wird wirklich gesendet."""
    form = await read_form(request)
    source = source_for(db, user, sid)
    if source.type not in sources.FETCHERS:
        raise HTTPException(400, "Für diese Quelle nicht möglich")
    if not source.tenant.active:
        flash(request, "Die Löschgruppe ist inaktiv, es wird nichts verarbeitet.", "err")
        return go(f"/tenants/{source.tenant_id}")
    try:
        msg = await asyncio.to_thread(sources.FETCHERS[source.type], source.config, text(form, "ref", 600))
        matched = await asyncio.to_thread(_process_one, source.id, msg)
    except Exception as exc:
        flash(request, f"Nachricht konnte nicht verarbeitet werden ({type(exc).__name__}: {str(exc)[:200]})", "err")
        return go(f"/tenants/{source.tenant_id}")
    back = form.get("back") == "resend"
    if matched:
        mode = "Testmodus: nichts gesendet" if source.tenant.test_mode else "an DIVERA übergeben"
        flash(request, f"„{msg['subject'][:80]}“ verarbeitet, {matched} {'Regel hat' if matched == 1 else 'Regeln haben'} gegriffen ({mode}). Details stehen {'im Protokoll' if back else 'unten'}.")
    else:
        flash(request, f"„{msg['subject'][:80]}“ verarbeitet, aber keine Regel passt. Öffne die Regel und prüfe sie mit dieser Nachricht in der Live-Ansicht.", "err")
    return go(f"/sources/{sid}/resend" if back else f"/logs?tenant={source.tenant_id}")


RESEND_COUNT = 25


@app.get("/sources/{sid}/resend")
async def source_resend(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:1", "send"))):
    """Zeigt die letzten Nachrichten der Quelle mit der Regel, die greifen würde, und einem Knopf zum Nachsenden je Nachricht."""
    source = source_for(db, user, sid)
    if source.type not in sources.RECENT:
        raise HTTPException(400, "Für diese Quelle nicht möglich")
    rows, error = [], ""
    try:
        recent = await asyncio.to_thread(sources.RECENT[source.type], source.config, RESEND_COUNT)
    except Exception as exc:
        recent, error = [], f"Die Nachrichten von „{source.name}“ konnten nicht geladen werden ({type(exc).__name__}: {str(exc)[:200]})."
    active = rules.applicable_rules(db, source)
    for msg in recent:
        hits = []
        for rule in active:
            data = rules.preview(rule, msg)
            if data["match"]:
                hits.append({"rule": rule.name, "title": data["fields"][0]["value"], "kind": rule.kind})
                if rule.stop:
                    break
        last = db.scalars(select(m.Log).where(m.Log.tenant_id == source.tenant_id, m.Log.source_name == source.name,
                                              m.Log.subject == msg["subject"][:300], m.Log.sender == msg["from"][:200])
                          .order_by(m.Log.id.desc()).limit(1)).first()
        rows.append({"ts": msg["ts"], "from": msg["from"], "subject": msg["subject"], "ref": msg.get("ref", ""), "hits": hits, "last": last})
    return page(request, "source_resend.html", user, tenant=source.tenant, source=source, rows=rows, error=error, has_rules=bool(active))


@app.get("/sources/{sid}/reset")
def source_reset_form(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:2", "users:2"))):
    source = source_for(db, user, sid)
    if source.type not in sources.POLLERS:
        raise HTTPException(400, "Für diese Quelle nicht möglich")
    suggestion = (dt.datetime.now(TZ) - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M")
    remembered = db.scalar(select(func.count(m.Processed.id)).where(m.Processed.source_id == sid))
    return page(request, "source_reset.html", user, tenant=source.tenant, source=source, suggestion=suggestion, remembered=remembered,
                per_poll=sources.MAX_PER_POLL)


@app.post("/sources/{sid}/reset")
async def source_reset(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:2", "users:2"))):
    """Setzt den Lesestand einer Quelle zurück: entweder neu ab jetzt oder ab einem gewählten Zeitpunkt erneut lesen."""
    form = await read_form(request)
    source = source_for(db, user, sid)
    if source.type not in sources.POLLERS:
        raise HTTPException(400, "Für diese Quelle nicht möglich")
    if form.get("mode") == "since":
        try:
            start = dt.datetime.fromisoformat(str(form.get("since", ""))).replace(tzinfo=TZ)
        except ValueError:
            flash(request, "Bitte Datum und Uhrzeit wählen, ab denen erneut gelesen werden soll.", "err")
            return go(f"/sources/{sid}/reset")
        if start > dt.datetime.now(TZ):
            flash(request, "Der Zeitpunkt muss in der Vergangenheit liegen.", "err")
            return go(f"/sources/{sid}/reset")
        stamp = start.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        source.state = json.dumps({"since": stamp, "floor": stamp, "recent": {}} if source.type == "m365" else {"rewind": stamp})
        what = f"liest Nachrichten ab {start.strftime('%d.%m.%Y %H:%M')} erneut"
    else:
        source.state, what = "{}", "beginnt ab jetzt neu"
    db.execute(delete(m.Processed).where(m.Processed.source_id == sid))
    source.last_poll, source.last_error = None, ""  # sofort abfragen
    syslog.note(db, "warnung", "Quelle", f"Lesestand von „{source.name}“ zurückgesetzt: {what}", tenant=source.tenant, actor=user.username)
    db.commit()
    flash(request, f"Zurückgesetzt: „{source.name}“ {what}. Der nächste Abruf läuft in wenigen Sekunden; das Ergebnis steht im Protokoll.")
    return go(f"/tenants/{source.tenant_id}")


@app.post("/sources/{sid}/token")
async def source_token(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:2"))):
    await read_form(request)
    source = source_for(db, user, sid)
    if source.type == "webhook":
        source.webhook_token = secrets.token_urlsafe(32)
        db.commit()
        flash(request, "Neue Webhook-Adresse erzeugt. Die alte ist ab sofort ungültig.")
    return go(f"/tenants/{source.tenant_id}")


@app.post("/sources/{sid}/delete")
async def source_delete(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("sources:2"))):
    await read_form(request)
    source = source_for(db, user, sid)
    tid = source.tenant_id
    db.delete(source)
    db.commit()
    flash(request, "Quelle gelöscht.")
    return go(f"/tenants/{tid}")


# ---------- Regeln ----------

def directory_of(tenant: m.Tenant) -> dict:
    data = json.loads(tenant.directory or "{}")
    return {"persons": data.get("persons") or [], "groups": data.get("groups") or []}


def rule_page(request, user, tenant, rule, **extra):
    directory = directory_of(tenant)
    chosen = {"persons": [int(i) for i in rules.id_list(rule.ucr_ids)] if rule else [],
              "groups": [int(i) for i in rules.id_list(rule.group_ids)] if rule else []}
    known = {kind: {entry["id"] for entry in directory[kind]} for kind in directory}
    stale = {kind: [i for i in chosen[kind] if i not in known[kind]] for kind in chosen}  # gewählt, aber nicht mehr in der Liste
    return page(request, "rule_form.html", user, tenant=tenant, rule=rule, directory=directory, chosen=chosen, stale=stale, **extra)


def apply_rule_form(rule: m.Rule, form, db: Session) -> str:
    """Überträgt die Formularwerte auf die Regel. Gibt eine Fehlermeldung zurück oder ''."""
    rule.name = text(form, "name", 120) or "Regel"
    rule.active, rule.priority = "active" in form, "priority" in form
    rule.push = form.get("push") != "0"
    rule.attachments = form.get("attachments") if form.get("attachments") in ("pdf", "all") else ""  # Vorgabe: keine Anhänge
    rule.require_regex, rule.stop = "require_regex" in form, "stop" in form
    rule.kind = "alarm" if form.get("kind") == "alarm" else "news"  # Alarm nur bei ausdrücklicher Auswahl
    try:
        rule.position = int(form.get("position") or 10)
    except ValueError:
        rule.position = 10
    source_id = int(form["source_id"]) if form.get("source_id") else None
    if source_id and need(db.get(m.Source, source_id)).tenant_id != rule.tenant_id:
        raise HTTPException(400, "Quelle gehört zu einer anderen Löschgruppe")
    rule.source_id = source_id
    for key in ("match_from", "match_subject", "match_body"):
        setattr(rule, key, text(form, key, 500))
    rule.ric = text(form, "ric", 300)
    rule.ucr_ids = ",".join(rules.id_list(form.getlist("ucr")))[:1000]
    rule.group_ids = ",".join(rules.id_list(form.getlist("grp")))[:1000]
    for key in ("extract_regex", "title_tpl", "text_tpl", "address_tpl", "extra_params"):
        setattr(rule, key, str(form.get(key, "")).replace("\r\n", "\n").strip()[:4000])
    for number, line in enumerate(rule.extract_regex.splitlines(), 1):
        try:
            re.compile(line)
        except re.error as exc:
            return f"Ausdruck in Zeile {number} ungültig: {exc}."
    return ""


def read_sample(form) -> dict | None:
    if not (form.get("t_from") or form.get("t_subject") or form.get("t_body")):
        return None
    return {"from": text(form, "t_from"), "subject": text(form, "t_subject"),
            "body": str(form.get("t_body", "")).replace("\r\n", "\n")[:20000],
            "date": m.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}


def evaluate(rule: m.Rule, sample: dict) -> dict:
    """Probelauf einer Regel gegen eine Beispielnachricht, ohne etwas zu senden."""
    try:
        values = rules.match_rule(rule, sample)
    except re.error as exc:
        return {"match": False, "error": str(exc)}
    return {"match": values is not None, "payload": rules.build_payload(rule, values) if values else None,
            "values": {k: v for k, v in (values or {}).items() if k != "body"}}


def unsaved_rule(form, db: Session, user: m.User) -> m.Rule:
    """Regel nur im Speicher, damit ein Probelauf oder Fehler nichts an der Datenbank ändert."""
    rule = m.Rule()
    if form.get("id"):
        existing = rule_for(db, user, int(form["id"]))
        rule.id, rule.tenant_id = existing.id, existing.tenant_id
    else:
        rule.tenant_id = tenant_for(db, user, int(form["tenant_id"])).id
    return rule


@app.get("/tenants/{tid}/rules/new")
def rule_new(tid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:2"))):
    return rule_page(request, user, tenant_for(db, user, tid), None)


@app.get("/rules/{rid}/edit")
def rule_edit(rid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:1"))):
    rule = rule_for(db, user, rid)
    return rule_page(request, user, rule.tenant, rule)


@app.post("/rules/test")
async def rule_test(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:1"))):
    form = await read_form(request)
    rule = unsaved_rule(form, db, user)
    error = apply_rule_form(rule, form, db)
    sample = read_sample(form)
    tenant = tenant_for(db, user, rule.tenant_id)
    if not error and not sample:
        error = "Zum Prüfen bitte unten eine Beispielnachricht eintragen."
    result = evaluate(rule, sample) if sample and not error else None
    return rule_page(request, user, tenant, rule, sample=sample, result=result, error=error)


CHECK_COUNT = 10


@app.post("/rules/check")
async def rule_check(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:1", "sources:1"))):
    """Prüft die Regel, wie sie gerade im Formular steht, gegen die neuesten Nachrichten der Quelle. Speichert und sendet nichts."""
    form = await read_form(request)
    rule = unsaved_rule(form, db, user)
    error = apply_rule_form(rule, form, db)
    sample = read_sample(form)
    tenant = tenant_for(db, user, rule.tenant_id)
    pollable = [s for s in tenant.sources if s.type in sources.RECENT]
    source = next((s for s in pollable if s.id == rule.source_id), None) if rule.source_id else (pollable[0] if pollable else None)
    check = None
    if not error and source is None:
        error = "Diese Prüfung braucht ein Postfach als Quelle. Für Webhooks nutze die Beispielnachricht."
    if not error:
        try:
            recent = await asyncio.to_thread(sources.RECENT[source.type], source.config, CHECK_COUNT)
        except Exception as exc:
            error = f"Die Nachrichten von „{source.name}“ konnten nicht geladen werden ({type(exc).__name__}: {str(exc)[:200]})."
        else:
            rows = await asyncio.to_thread(check_rows, rule, recent)
            check = {"source": source.name, "rows": rows, "hits": sum(1 for r in rows if r["match"]), "files": bool(rules.attach_mode(rule))}
    return rule_page(request, user, tenant, rule, sample=sample, result=evaluate(rule, sample) if sample and not error else None,
                     error=error, check=check)


def check_rows(rule: m.Rule, recent: list[dict]) -> list[dict]:
    """Wertet die Regel gegen die letzten Nachrichten aus; mit Anhängen auch, welche Dateien mitgehen würden."""
    rows = []
    for msg in recent:
        data = rules.preview(rule, msg)
        failed = [c["label"] for c in data["conditions"] if not c["ok"]]
        if data["require_regex"] and any(not e["ok"] for e in data["expressions"]):
            failed.append("Ausdruck")
        files, skipped = [], []
        if data["match"] and rules.attach_mode(rule):
            try:
                chosen, skipped = rules.choose_attachments(rules.attach_mode(rule), sources.attachments_of(msg))
                files = [item["name"] for item in chosen]
            except Exception as exc:
                skipped = [f"Anhänge nicht lesbar ({type(exc).__name__})"]
        rows.append({"ts": msg["ts"], "from": msg["from"], "subject": msg["subject"], "match": data["match"],
                     "title": data["fields"][0]["value"], "failed": failed, "files": files, "skipped": skipped})
    return rows


@app.post("/rules/preview")
async def rule_preview(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:1"))):
    """Live-Ansicht: wertet die gerade im Formular stehenden Werte aus. Speichert und sendet nichts."""
    form = await read_form(request)
    rule = unsaved_rule(form, db, user)
    error = apply_rule_form(rule, form, db)
    sample = read_sample(form)
    if not sample:
        return JSONResponse({"state": "nosample"})
    data = rules.preview(rule, sample)
    directory = directory_of(tenant_for(db, user, rule.tenant_id))
    def names(kind: str, ids: str) -> list[str]:
        lookup = {str(entry["id"]): entry["name"] for entry in directory[kind]}
        return [lookup.get(i, f"ID {i}") for i in rules.id_list(ids)]
    data.update(state="ok", form_error=error, persons=names("persons", rule.ucr_ids), groups=names("groups", rule.group_ids),
                user_key=bool(tenant_for(db, user, rule.tenant_id).accesskey_user_enc))
    return JSONResponse(data)


@app.post("/rules/send-test")
async def rule_send_test(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:1", "send"))):
    """Sendet das Ergebnis der Regel für die Beispielnachricht wirklich an DIVERA, auch im Testmodus.

    Zwei Schritte: erst eine Bestätigungsseite mit genau dem, was gesendet würde, dann das Senden.
    """
    form = await read_form(request)
    rule = unsaved_rule(form, db, user)
    error = apply_rule_form(rule, form, db)
    sample = read_sample(form)
    tenant = tenant_for(db, user, rule.tenant_id)
    if not error and not sample:
        error = "Zum Senden bitte unten eine Beispielnachricht eintragen."
    if not error and not tenant.accesskey_enc:
        error = "Für diese Löschgruppe ist kein DIVERA-Accesskey hinterlegt."
    data = rules.preview(rule, sample) if sample and not error else None
    if data and not data["match"]:
        error = "Die Regel greift bei der Beispielnachricht nicht, deshalb würde auch im Betrieb nichts gesendet."
    if error:
        return rule_page(request, user, tenant, rule, sample=sample, result=evaluate(rule, sample) if sample else None, error=error)
    directory = directory_of(tenant)
    def names(kind: str, ids: str) -> list[str]:
        lookup = {str(entry["id"]): entry["name"] for entry in directory[kind]}
        return [lookup.get(i, f"ID {i}") for i in rules.id_list(ids)]
    if form.get("confirm") != "ja":
        fields = [(k, v) for k, v in form.multi_items() if k not in ("csrf", "confirm") and isinstance(v, str)]
        return page(request, "rule_send_confirm.html", user, tenant=tenant, rule=rule, data=data, fields=fields,
                    persons=names("persons", rule.ucr_ids), groups=names("groups", rule.group_ids))
    ok, detail = await asyncio.to_thread(rules.send_divera, rules.key_for(tenant, data["payload"]), data["payload"])
    detail += rules.refusal_hint(tenant, data["payload"], detail)
    db.add(m.Log(tenant_id=tenant.id, tenant_name=tenant.name, source_name="Testsendung von Hand", rule_name=rule.name,
                 sender=sample["from"][:200], subject=sample["subject"][:300], status="gesendet" if ok else "fehler",
                 detail=f"{rules.title_of(data['payload'])} | {detail} | ausgelöst von {user.username}"[:2000]))
    db.commit()
    return rule_page(request, user, tenant, rule, sample=sample, result=evaluate(rule, sample), send_result={"ok": ok, "detail": detail})


@app.post("/rules/save")
async def rule_save(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:2"))):
    form = await read_form(request)
    draft = unsaved_rule(form, db, user)
    error = apply_rule_form(draft, form, db)
    sample = read_sample(form)
    if error:
        return rule_page(request, user, tenant_for(db, user, draft.tenant_id), draft, sample=sample, error=error)
    rule = rule_for(db, user, draft.id) if draft.id else m.Rule(tenant_id=draft.tenant_id)
    apply_rule_form(rule, form, db)
    db.add(rule)
    db.commit()
    if sample:  # Beispielnachricht stehen lassen, damit man weiter herantesten kann
        return rule_page(request, user, rule.tenant, rule, sample=sample, result=evaluate(rule, sample), just_saved=True)
    flash(request, "Regel gespeichert.")
    return go(f"/rules/{rule.id}/edit")


@app.post("/sources/{sid}/suggest")
async def rule_suggest(sid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:2", "sources:1"))):
    """Erzeugt aus einer Nachricht der Quelle einen ungespeicherten Regelvorschlag."""
    form = await read_form(request)
    source = source_for(db, user, sid)
    if source.type == "webhook":
        last = json.loads(source.state or "{}").get("last")
        if not last:
            flash(request, "Für diese Quelle ist noch nichts eingegangen.", "err")
            return go(f"/tenants/{source.tenant_id}")
        msg = {"from": last.get("from", ""), "subject": last.get("subject", ""), "body": last.get("body", ""),
               "extra": last.get("fields") or {}}
    else:
        try:
            msg = await asyncio.to_thread(sources.FETCHERS[source.type], source.config, text(form, "ref", 600))
        except Exception as exc:
            flash(request, f"Nachricht konnte nicht geladen werden ({type(exc).__name__}: {str(exc)[:200]})", "err")
            return go(f"/tenants/{source.tenant_id}")
    # Vergleich mit weiteren aktuellen Nachrichten desselben Absenders, damit der Vorschlag nicht nur auf diese eine passt
    others = []
    if source.type != "webhook":
        try:
            listing = await asyncio.to_thread(sources.listing, source.type, source.config, CHECK_COUNT)
            same = [i["subject"] for i in listing["items"] if i["from"].lower() == msg["from"].lower()]
            if msg["subject"] in same:
                same.remove(msg["subject"])  # die Beispielnachricht selbst zählt nicht als Vergleich
            others = same
        except Exception:
            others = []
    proposal = suggest.suggest(msg, others)
    rule = m.Rule(tenant_id=source.tenant_id, source_id=source.id, active=True, position=10, match_body="",
                  require_regex=False, kind="news", ric="", ucr_ids="", group_ids="", priority=False, push=True, extra_params="", stop=True,
                  **proposal["fields"])
    sample = dict(msg, body=msg["body"][:20000], date=m.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    return rule_page(request, user, source.tenant, rule, sample=sample, result=evaluate(rule, sample), notes=proposal["notes"])


@app.post("/rules/{rid}/delete")
async def rule_delete(rid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("rules:2"))):
    await read_form(request)
    rule = rule_for(db, user, rid)
    tid = rule.tenant_id
    db.delete(rule)
    db.commit()
    flash(request, "Regel gelöscht.")
    return go(f"/tenants/{tid}")


# ---------- Protokoll und Benutzer ----------

@app.get("/logs")
def logs_view(request: Request, tenant: int | None = None, status: str = "", view: str = "", level: str = "", category: str = "",
              db: Session = Depends(get_db), user: m.User = Depends(allow("logs:1"))):
    tenants = visible_tenants(db, user)
    visible = [t.id for t in tenants]
    is_admin = access.perms_of(user)["users"] == 2
    since = m.utcnow() - dt.timedelta(hours=24)
    scope = m.SystemEvent.tenant_id.in_(visible) if not is_admin else None  # allgemeine Einträge nur für die Rechteverwaltung
    problems = select(func.count(m.SystemEvent.id)).where(m.SystemEvent.level == "fehler", m.SystemEvent.ts >= since)
    system_errors = db.scalar(problems.where(scope) if scope is not None else problems)
    common = dict(tenants=tenants, sel_tenant=tenant, view="system" if view == "system" else "", system_errors=system_errors, is_admin=is_admin)
    if view == "system":
        query = select(m.SystemEvent).order_by(m.SystemEvent.id.desc()).limit(300)
        if scope is not None:
            query = query.where(scope)
        if tenant:
            query = query.where(m.SystemEvent.tenant_id == tenant)
        if level:
            query = query.where(m.SystemEvent.level == level)
        if category:
            query = query.where(m.SystemEvent.category == category)
        return page(request, "logs.html", user, events=db.scalars(query).all(), levels=syslog.LEVELS, categories=syslog.CATEGORIES,
                    sel_level=level, sel_category=category, logs=[], sel_status="", **common)
    query = select(m.Log).where(m.Log.tenant_id.in_(visible)).order_by(m.Log.id.desc()).limit(300)
    if tenant:
        query = query.where(m.Log.tenant_id == tenant)
    if status:
        query = query.where(m.Log.status == status)
    return page(request, "logs.html", user, logs=db.scalars(query).all(), sel_status=status, **common)


# ---------- Benutzer und Rechte ----------

def admins_left(db: Session) -> int:
    return sum(1 for u in db.scalars(select(m.User)) if access.perms_of(u)["users"] == 2)


def public_url(request: Request, settings: dict) -> str:
    """Adresse, unter der Benutzer das Gateway erreichen: aus den Einstellungen, sonst aus dem aktuellen Aufruf."""
    return (settings.get("base_url") or str(request.base_url)).rstrip("/") + "/"


def start_invite(target: m.User) -> str:
    """Erzeugt einen Einmal-Link-Schlüssel. Gespeichert wird nur sein Hash."""
    token = secrets.token_urlsafe(32)
    target.invite_hash = hashlib.sha256(token.encode()).hexdigest()
    target.invite_expires = m.utcnow() + dt.timedelta(hours=mailer.INVITE_HOURS)
    return token


async def send_invite(request: Request, db: Session, target: m.User, inviter: m.User) -> str:
    """Schickt die Einladung. Gibt '' zurück oder eine Fehlermeldung; der Benutzer bleibt in jedem Fall angelegt."""
    settings = mailer.load(db)
    token = start_invite(target)
    db.commit()
    base = public_url(request, settings)
    subject, body = mailer.invite_text(target.username, f"{base}invite/{token}", base, inviter.username)
    try:
        await asyncio.to_thread(mailer.deliver, settings, target.email, subject, body)
    except RuntimeError as exc:
        syslog.record("fehler", "E-Mail-Versand", f"Einladung an „{target.username}“ konnte nicht verschickt werden", str(exc), actor=inviter.username)
        return str(exc)
    syslog.record("info", "E-Mail-Versand", f"Einladung an „{target.username}“ verschickt", target.email, actor=inviter.username)
    return ""


def all_tenant_ids(db: Session) -> set[int]:
    return set(db.scalars(select(m.Tenant.id)))


def managed_user(db: Session, actor: m.User, uid: int) -> m.User:
    """Ein Benutzer, den actor verwalten darf. Andere sind für ihn nicht vorhanden."""
    target = need(db.get(m.User, uid))
    if not access.manages(actor, target, all_tenant_ids(db)):
        raise HTTPException(404, "Nicht gefunden")
    return target


def user_form_page(request, user, db, target, **extra):
    extra.setdefault("mail_ready", mailer.configured(mailer.load(db)))
    perms = access.perms_of(target) if target is not None and target.id else dict(access.PRESETS["viewer"])
    admin = access.is_admin(user)
    scope = access.scope_of(user, all_tenant_ids(db))
    presets = {key: value for key, value in access.PRESETS.items() if not access.limit_to(user, value)}
    return page(request, "user_form.html", user, target=target, tperms=perms, areas=access.AREAS, presets=presets,
                allowed_levels=access.grantable_levels(user), role_names=access.ROLE_NAMES, role_hints=access.ROLE_HINTS, send_hint=access.SEND_HINT,
                tenants=[t for t in db.scalars(select(m.Tenant).order_by(m.Tenant.name)) if admin or t.id in scope],
                may_all=access.sees_all(user), restricted=not admin,
                t_all=access.sees_all(target) if target is not None and target.id else False,
                t_ids=access.tenant_ids(target) if target is not None and target.id else set(), **extra)


@app.get("/users")
def users_view(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:1"))):
    names = {t.id: t.name for t in db.scalars(select(m.Tenant))}
    ids, now = set(names), m.utcnow()
    rows = [{"user": u, "role": access.role_of(u), "all": access.sees_all(u),
             "pending": bool(u.invite_hash and u.invite_expires and u.invite_expires > now and not u.last_login),
             "tenants": [names[i] for i in sorted(access.tenant_ids(u)) if i in names], "editable": access.manages(user, u, ids)}
            for u in db.scalars(select(m.User).order_by(m.User.username)) if u.id == user.id or access.manages(user, u, ids)]
    return page(request, "users.html", user, rows=rows, restricted=not access.is_admin(user),
                scope_names=[names[i] for i in sorted(access.scope_of(user, ids))])


@app.get("/users/new")
def users_new(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:1"))):
    return user_form_page(request, user, db, None)


@app.get("/users/{uid}/edit")
def users_edit(uid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:1"))):
    return user_form_page(request, user, db, managed_user(db, user, uid))


@app.post("/users/save")
async def users_save(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:1"))):
    form = await read_form(request)
    password = str(form.get("password", ""))
    email = text(form, "email", 200)
    invite = "send_invite" in form
    target = managed_user(db, user, int(form["id"])) if form.get("id") else None
    back = f"/users/{target.id}/edit" if target else "/users/new"
    perms, everything, ids = access.from_form(form)
    if not access.is_admin(user):   # Verwalter der eigenen Löschgruppen: nur eigene Löschgruppen, höchstens eigene Rechte
        too_much = access.limit_to(user, perms)
        if too_much:
            flash(request, "Nicht gespeichert: Du kannst höchstens die Rechte vergeben, die du selbst hast. Zu hoch: " + ", ".join(too_much) + ".", "err")
            return go(back)
        chosen = {int(i) for i in ids.split(",") if i}
        scope = access.scope_of(user, all_tenant_ids(db))
        if everything and not access.sees_all(user):
            flash(request, "Nicht gespeichert: „Alle Löschgruppen“ darfst du nicht vergeben.", "err")
            return go(back)
        if not everything and (not chosen or not chosen <= scope):
            flash(request, "Nicht gespeichert: Bitte mindestens eine deiner eigenen Löschgruppen ankreuzen.", "err")
            return go(back)
    if email and not mailer.valid_address(email):
        flash(request, "Die E-Mail-Adresse ist ungültig.", "err")
        return go(back)
    if invite and not email:
        flash(request, "Für die Einladung per E-Mail fehlt die E-Mail-Adresse.", "err")
        return go(back)
    if invite and not mailer.configured(mailer.load(db)):
        flash(request, "Der E-Mail-Versand ist noch nicht eingerichtet. Bitte zuerst unter „Einstellungen“ eintragen.", "err")
        return go(back)
    if password and len(password) < 12:
        flash(request, "Das Passwort braucht mindestens 12 Zeichen." + (" Leer lassen, um es nicht zu ändern." if target else ""), "err")
        return go(back)
    created = target is None
    if created:
        username = text(form, "username", 80)
        if not username or db.scalar(select(m.User).where(m.User.username == username)):
            flash(request, "Benutzername fehlt oder ist schon vergeben.", "err")
            return go(back)
        if not password and not invite:
            flash(request, "Bitte ein Passwort vergeben oder die Einladung per E-Mail ankreuzen.", "err")
            return go(back)
        # ohne eigenes Passwort bekommt das Konto ein zufälliges, das niemand kennt; es wird über den Einladungslink ersetzt
        target = m.User(username=username, password_hash=sec.hash_password(password or secrets.token_urlsafe(32)))
    elif password:
        target.password_hash = sec.hash_password(password)
    target.email = email
    target.perms, target.all_tenants, target.tenant_ids = json.dumps(perms), everything, ids
    db.add(target)
    db.flush()
    if admins_left(db) == 0:
        db.rollback()
        flash(request, "Nicht gespeichert: Es muss mindestens ein Benutzer übrig bleiben, der Benutzer und Rechte verwalten darf.", "err")
        return go(back)
    syslog.note(db, "info", "Benutzer", f"Benutzer „{target.username}“ {'angelegt' if created else 'geändert'}",
                f"Rolle: {access.role_of(target)}" + (", Passwort neu gesetzt" if password and not created else ""), actor=user.username)
    db.commit()
    if target.id == user.id:  # wer sein eigenes Passwort ändert, bleibt angemeldet
        request.session["pw"] = sec.session_stamp(target.password_hash)
    if invite:
        problem = await send_invite(request, db, target, user)
        if problem:
            flash(request, f"Benutzer {target.username} gespeichert, aber die Einladung ging nicht raus: {problem} "
                           "Du kannst sie beim Benutzer erneut senden.", "err")
            return go(f"/users/{target.id}/edit")
        flash(request, f"Benutzer {target.username} gespeichert. Die Einladung wurde an {target.email} geschickt.")
    else:
        flash(request, f"Benutzer {target.username} gespeichert.")
    return go("/users")


@app.post("/users/{uid}/invite")
async def users_invite(uid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:1"))):
    """Schickt einem Benutzer (erneut) einen Link, mit dem er sein Passwort selbst festlegt."""
    await read_form(request)
    target = managed_user(db, user, uid)
    if not target.email:
        flash(request, "Bei diesem Benutzer ist keine E-Mail-Adresse hinterlegt.", "err")
    else:
        problem = await send_invite(request, db, target, user)
        if problem:
            flash(request, f"Die Einladung ging nicht raus: {problem}", "err")
        else:
            flash(request, f"Link zum Festlegen des Passworts an {target.email} geschickt. Er gilt {mailer.INVITE_HOURS} Stunden.")
    return go(f"/users/{uid}/edit")


def invited_user(db: Session, token: str) -> m.User | None:
    digest = hashlib.sha256(token.encode()).hexdigest()
    found = db.scalar(select(m.User).where(m.User.invite_hash == digest))
    if not found or not found.invite_expires or found.invite_expires < m.utcnow():
        return None
    return found


@app.get("/invite/{token}")
def invite_form(token: str, request: Request, db: Session = Depends(get_db)):
    return page(request, "invite.html", None, target=invited_user(db, token), token=token, hours=mailer.INVITE_HOURS)


@app.post("/invite/{token}")
async def invite_save(token: str, request: Request, db: Session = Depends(get_db)):
    form = await read_form(request)
    target = invited_user(db, token)
    if target is None:
        return page(request, "invite.html", None, target=None, token=token, hours=mailer.INVITE_HOURS)
    password = str(form.get("password", ""))
    if len(password) < 12 or password != str(form.get("repeat", "")):
        flash(request, "Das Passwort braucht mindestens 12 Zeichen, und beide Eingaben müssen gleich sein.", "err")
        return go(f"/invite/{token}")
    target.password_hash = sec.hash_password(password)
    target.invite_hash, target.invite_expires = "", None  # Link ist damit verbraucht
    syslog.note(db, "info", "Benutzer", f"„{target.username}“ hat über den Einladungslink ein Passwort festgelegt", actor=target.username)
    db.commit()
    flash(request, "Passwort gespeichert. Du kannst dich jetzt anmelden.")
    return go("/login")


# ---------- Sicherung ----------

@app.get("/backup")
def backup_view(request: Request, user: m.User = Depends(allow("users:2"))):
    return page(request, "backup.html", user, items=backup.listing(), keep=backup.KEEP, hours=backup.AUTO_HOURS, folder=backup.DIR)


@app.post("/backup/download")
async def backup_download(request: Request, user: m.User = Depends(allow("users:2"))):
    """Erzeugt eine frische Sicherung und liefert sie als Datei aus, auf Wunsch mit dem SECRET_KEY."""
    form = await read_form(request)
    with_key = "with_key" in form
    name, data = await asyncio.to_thread(backup.build, with_key)
    syslog.record("warnung" if with_key else "info", "Sicherung",
                  "Sicherung heruntergeladen" + (" (mit SECRET_KEY)" if with_key else ""), name, actor=user.username)
    return Response(data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@app.post("/backup/store")
async def backup_store(request: Request, user: m.User = Depends(allow("users:2"))):
    await read_form(request)
    try:
        name = await asyncio.to_thread(backup.store)
    except Exception as exc:
        syslog.record("fehler", "Sicherung", "Sicherung auf dem Server fehlgeschlagen", f"{type(exc).__name__}: {exc}", actor=user.username)
        flash(request, f"Die Sicherung konnte nicht abgelegt werden ({type(exc).__name__}: {str(exc)[:200]}).", "err")
        return go("/backup")
    syslog.record("info", "Sicherung", "Sicherung auf dem Server abgelegt", name, actor=user.username)
    flash(request, f"Sicherung „{name}“ abgelegt.")
    return go("/backup")


@app.get("/backup/file/{name}")
def backup_file(name: str, user: m.User = Depends(allow("users:2"))):
    path = need(backup.path_of(name))
    syslog.record("info", "Sicherung", "Abgelegte Sicherung heruntergeladen", name, actor=user.username)
    return FileResponse(path, media_type="application/zip", filename=name, headers={"Cache-Control": "no-store"})


@app.post("/backup/file/{name}/delete")
async def backup_delete(name: str, request: Request, user: m.User = Depends(allow("users:2"))):
    await read_form(request)
    os.remove(need(backup.path_of(name)))
    syslog.record("warnung", "Sicherung", "Abgelegte Sicherung gelöscht", name, actor=user.username)
    flash(request, f"Sicherung „{name}“ gelöscht.")
    return go("/backup")


@app.get("/settings")
def settings_view(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:2"))):
    settings = mailer.load(db)
    return page(request, "settings.html", user, s=settings, has_password=bool(settings["smtp_password"]),
                ready=mailer.configured(settings), detected=str(request.base_url))


@app.post("/settings")
async def settings_save(request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:2"))):
    form = await read_form(request)
    values = {"smtp_host": text(form, "smtp_host", 200), "smtp_user": text(form, "smtp_user", 200),
              "smtp_security": text(form, "smtp_security", 10) if text(form, "smtp_security") in ("starttls", "ssl", "none") else "starttls",
              "smtp_port": text(form, "smtp_port", 5) if text(form, "smtp_port").isdigit() else "",
              "mail_from": text(form, "mail_from", 200), "base_url": text(form, "base_url", 200)}
    if values["mail_from"] and not mailer.valid_address(values["mail_from"]):
        flash(request, "Die Absenderadresse ist ungültig. Nichts gespeichert.", "err")
        return go("/settings")
    if values["base_url"] and not re.match(r"^https?://[^\s/]+", values["base_url"]):
        flash(request, "Die Adresse des Gateways muss mit http:// oder https:// beginnen. Nichts gespeichert.", "err")
        return go("/settings")
    if str(form.get("smtp_password", "")):
        values["smtp_password"] = str(form["smtp_password"])
    if "smtp_password_clear" in form:
        values["smtp_password"] = ""
    mailer.save(db, values)
    syslog.record("info", "Einstellungen", "Einstellungen für den E-Mail-Versand gespeichert", actor=user.username)
    if "send_test" in form:
        to = text(form, "test_to", 200)
        try:
            await asyncio.to_thread(mailer.deliver, mailer.load(db), to, "Testnachricht vom DIVERA Gateway",
                                    "Der E-Mail-Versand des DIVERA Gateway funktioniert.\n")
            flash(request, f"Gespeichert. Testnachricht an {to} verschickt.")
        except RuntimeError as exc:
            syslog.record("fehler", "E-Mail-Versand", "Testnachricht konnte nicht verschickt werden", str(exc), actor=user.username)
            flash(request, f"Gespeichert, aber die Testnachricht ging nicht raus: {exc}", "err")
    else:
        flash(request, "Einstellungen gespeichert.")
    return go("/settings")


@app.post("/users/{uid}/delete")
async def users_delete(uid: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(allow("users:1"))):
    await read_form(request)
    if uid == user.id:
        flash(request, "Du kannst dich nicht selbst löschen.", "err")
    else:
        removed = managed_user(db, user, uid)
        syslog.note(db, "warnung", "Benutzer", f"Benutzer „{removed.username}“ gelöscht", actor=user.username)
        db.delete(removed)
        db.commit()
        flash(request, "Benutzer gelöscht.")
    return go("/users")


@app.get("/account")
def account_view(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    return page(request, "account.html", user, role=access.role_of(user), options=notify.available(user), picked=notify.chosen(user),
                mail_ready=mailer.configured(mailer.load(db)), push_key=push.public_key(db), devices=push.devices_of(db, user.id))


@app.post("/account/notify")
async def account_notify(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    """Speichert die eigene E-Mail-Adresse und die gewählten Benachrichtigungen; auf Wunsch mit Probenachricht."""
    form = await read_form(request)
    address = text(form, "email", 200)
    if address and not mailer.valid_address(address):
        flash(request, "Die E-Mail-Adresse ist ungültig.", "err")
        return go("/account")
    allowed_keys = {option[0] for option in notify.available(user)}
    picked = [key for key in form.getlist("notify") if key in allowed_keys]
    if picked and not address and not push.devices_of(db, user.id):
        flash(request, "Für Benachrichtigungen bitte eine E-Mail-Adresse eintragen oder Push-Meldungen auf einem Gerät einschalten.", "err")
        return go("/account")
    user.email, user.notify = address, json.dumps(picked)
    db.add(user)
    syslog.note(db, "info", "Benutzer", f"{user.username} hat die eigenen Benachrichtigungen geändert",
                ", ".join(picked) or "keine", actor=user.username)
    db.commit()
    if "send_test" in form and not address:
        flash(request, "Gespeichert. Für die Probenachricht per E-Mail fehlt die Adresse; die Probemeldung für Push steht weiter unten.", "err")
        return go("/account")
    if "send_test" in form:
        settings = mailer.load(db)
        try:
            await asyncio.to_thread(mailer.deliver, settings, address, "DIVERA Gateway: Probenachricht",
                                    "Hallo,\n\nso sehen Benachrichtigungen des DIVERA Gateway aus. Der Versand an deine Adresse funktioniert.\n")
            flash(request, f"Gespeichert. Probenachricht an {address} verschickt.")
        except Exception as exc:
            flash(request, f"Gespeichert, aber die Probenachricht ging nicht raus: {exc}", "err")
        return go("/account")
    flash(request, "Benachrichtigungen gespeichert.")
    return go("/account")


@app.post("/account")
async def account_save(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    form = await read_form(request)
    if not sec.verify_password(str(form.get("current", "")), user.password_hash):
        flash(request, "Das aktuelle Passwort stimmt nicht.", "err")
    elif len(str(form.get("password", ""))) < 12:
        flash(request, "Das neue Passwort braucht mindestens 12 Zeichen.", "err")
    else:
        user.password_hash = sec.hash_password(str(form["password"]))
        request.session["pw"] = sec.session_stamp(user.password_hash)
        db.add(user)
        syslog.note(db, "info", "Benutzer", f"{user.username} hat das eigene Passwort geändert", actor=user.username)
        db.commit()
        flash(request, "Passwort geändert.")
    return go("/account")


# ---------- Als App: Manifest, Service Worker, Push-Meldungen ----------

@app.get("/manifest.webmanifest")
def manifest():
    return FileResponse(os.path.join(BASE, "static", "manifest.webmanifest"), media_type="application/manifest+json",
                        headers={"Cache-Control": "no-cache"})


@app.get("/sw.js")
def service_worker():
    """Der Service Worker muss an der Wurzel liegen, damit er für alle Seiten gilt. Die Versionsnummer erneuert seinen Zwischenspeicher."""
    with open(os.path.join(BASE, "static", "sw.js"), encoding="utf-8") as handle:
        script = handle.read().replace("__VERSION__", VERSION)
    return Response(script, media_type="text/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/offline")
def offline(request: Request):
    return templates.TemplateResponse(request, "offline.html", {})


def push_device(db: Session, user: m.User, form) -> m.PushDevice | None:
    """Das Gerät zur übergebenen Adresse, aber nur wenn es dem angemeldeten Benutzer gehört."""
    device = db.scalar(select(m.PushDevice).where(m.PushDevice.endpoint_hash == push.endpoint_hash(text(form, "endpoint", 1000))))
    return device if device is not None and device.user_id == user.id else None


@app.post("/push/subscribe")
async def push_subscribe(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    form = await read_form(request)
    known = push_device(db, user, form) is not None
    try:
        device = push.register(db, user, text(form, "endpoint", 1000), text(form, "p256dh", 120), text(form, "auth", 40),
                               request.headers.get("user-agent", ""))
    except ValueError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)
    if not known:
        syslog.record("info", "Benutzer", f"{user.username} hat Push-Meldungen auf einem Gerät eingeschaltet", device.label, actor=user.username)
    return {"ok": True}


@app.post("/push/unsubscribe")
async def push_unsubscribe(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    device = push_device(db, user, await read_form(request))
    if device is not None:
        syslog.note(db, "info", "Benutzer", f"{user.username} hat Push-Meldungen auf einem Gerät ausgeschaltet", device.label, actor=user.username)
        db.delete(device)
        db.commit()
    return {"ok": True}


@app.post("/push/test")
async def push_test(request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    device = push_device(db, user, await read_form(request))
    if device is None:
        return JSONResponse({"detail": "Dieses Gerät ist dem Gateway nicht bekannt. Bitte Push aus- und wieder einschalten."}, status_code=404)
    payload = {"title": "DIVERA Gateway: Probemeldung", "body": "So sehen Push-Meldungen des Gateways aus. Die Zustellung auf dieses Gerät funktioniert.",
               "url": "/account", "tag": "probe"}
    try:
        status = await asyncio.to_thread(push.send, push.server_key(db), push.contact(db), device, payload)
    except Exception as exc:
        return JSONResponse({"detail": f"Der Push-Dienst ist nicht erreichbar ({type(exc).__name__}). Der Server braucht ausgehendes HTTPS ins Internet."}, status_code=502)
    if status in push.GONE:
        db.delete(device)
        db.commit()
        return JSONResponse({"detail": "Der Push-Dienst kennt dieses Gerät nicht mehr. Bitte Push aus- und wieder einschalten."}, status_code=410)
    if not 200 <= status < 300:
        return JSONResponse({"detail": f"Der Push-Dienst hat die Meldung abgelehnt (HTTP {status})."}, status_code=502)
    device.last_ok = m.utcnow()
    db.commit()
    return {"ok": True}


@app.post("/push/devices/{did}/delete")
async def push_device_delete(did: int, request: Request, db: Session = Depends(get_db), user: m.User = Depends(current_user)):
    await read_form(request)
    device = db.get(m.PushDevice, did)
    if device is None or device.user_id != user.id:
        raise HTTPException(404, "Nicht gefunden")
    syslog.note(db, "info", "Benutzer", f"{user.username} hat ein Gerät für Push-Meldungen entfernt", device.label, actor=user.username)
    db.delete(device)
    db.commit()
    flash(request, "Gerät entfernt. Es bekommt keine Push-Meldungen mehr.")
    return go("/account")


# ---------- Webhook-Eingang (ohne Anmeldung, Schutz über das Token in der Adresse) ----------

def _webhook_process(source_id: int, msg: dict) -> int:
    with m.SessionLocal() as db:
        return rules.process_message(db, db.get(m.Source, source_id), msg)


@app.post("/hook/{token}")
async def webhook(token: str, request: Request, db: Session = Depends(get_db)):
    source = db.scalar(select(m.Source).where(m.Source.webhook_token == token, m.Source.type == "webhook"))
    if not source or not source.active or not source.tenant.active:
        raise HTTPException(404, "Nicht gefunden")
    raw = await request.body()
    if len(raw) > MAX_WEBHOOK_BYTES:
        raise HTTPException(413, "Zu groß")
    data: dict = {}
    content_type = request.headers.get("content-type", "")
    if "json" in content_type:
        try:
            parsed = json.loads(raw)
            data = parsed if isinstance(parsed, dict) else {"body": json.dumps(parsed, ensure_ascii=False)}
        except ValueError:
            raise HTTPException(400, "Ungültiges JSON")
    elif "form" in content_type:
        data = {k: str(v) for k, v in (await request.form()).items()}
    extra = {k: v for k, v in data.items() if isinstance(v, (str, int, float, bool)) and re.fullmatch(r"\w+", str(k))}
    msg = {
        "id": secrets.token_hex(8), "extra": extra,
        "from": str(data.get("from") or (request.client.host if request.client else "")),
        "subject": str(data.get("subject") or data.get("title") or ""),
        "body": str(data.get("body") or data.get("text") or data.get("message") or (raw.decode("utf-8", "replace") if not data else "")),
        "date": m.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    # Letzten Empfang für die Kontrollansicht merken (gekürzt, ohne den vollständigen Text)
    source.state = json.dumps({"last": {
        "ts": dt.datetime.now(TZ).strftime("%d.%m.%Y %H:%M:%S"), "from": msg["from"][:200], "subject": msg["subject"][:300],
        "preview": msg["body"][:200], "body": msg["body"][:4000], "fields": {k: str(v)[:100] for k, v in list(extra.items())[:30]}}})
    db.commit()
    matched = await asyncio.to_thread(_webhook_process, source.id, msg)
    return JSONResponse({"ok": True, "matched": matched})


@app.get("/help")
def help_view(request: Request, user: m.User = Depends(current_user)):
    return page(request, "help.html", user)


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": VERSION}
