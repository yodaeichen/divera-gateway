"""Durchlauftest ohne Netzwerk: Anmeldung, Löschgruppe, Quelle, Regel, Webhook, Protokoll.

Aufruf:  python tests/smoke_test.py
"""
import datetime as dt
import json
import os
import re
import sys
import tempfile

os.environ.update(SECRET_KEY="x" * 40, ADMIN_PASSWORD="test-passwort-123", COOKIE_SECURE="false",
                  DATA_DIR=tempfile.mkdtemp())
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402

from app import db as m  # noqa: E402
from app import rules, sources, worker  # noqa: E402
from app.main import app  # noqa: E402


def csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


with TestClient(app, base_url="http://testserver") as c:
    assert c.get("/", follow_redirects=False).status_code == 303, "ohne Anmeldung muss umgeleitet werden"
    tok = csrf(c.get("/login").text)
    from app.version import VERSION
    assert re.fullmatch(r"\d+\.\d+\.\d+", VERSION) and c.get("/healthz").json() == {"ok": True, "version": VERSION}
    assert f"## {VERSION}" in open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "CHANGELOG.md"), encoding="utf-8").read(), "CHANGELOG nachziehen"
    first = c.get("/login").text
    assert f"DIVERA Gateway {VERSION}" in first
    assert "powered by yodaeichen" in first and "https://github.com/sponsors/yodaeichen" in first and "<iframe" not in first
    assert "falsch" in c.post("/login", data={"csrf": tok, "username": "admin", "password": "nein"}).text
    tok = csrf(c.get("/login").text)
    assert c.post("/login", data={"username": "admin", "password": "test-passwort-123"}).status_code == 403, "CSRF"
    r = c.post("/login", data={"csrf": tok, "username": "admin", "password": "test-passwort-123"})
    assert "Löschgruppen" in r.text
    tok = csrf(r.text)

    r = c.post("/tenants/save", data={"csrf": tok, "name": "FF Musterstadt", "accesskey": "geheim123", "active": "on", "test_mode": "on"})
    assert "FF Musterstadt" in r.text and "geheim123" not in r.text
    assert "geheim123" not in c.get("/tenants/1/edit").text, "Accesskey darf nie angezeigt werden"

    for stype in ("m365", "imap", "webhook"):
        assert c.get(f"/tenants/1/sources/new?type={stype}").status_code == 200
    c.post("/sources/save", data={"csrf": tok, "tenant_id": "1", "type": "m365", "name": "Leitstelle", "directory_id": "dir-1",
                                  "client_id": "cid", "client_secret": "s3cret", "mailbox": "a@b.de", "folder": "inbox", "active": "on"})
    r = c.post("/sources/save", data={"csrf": tok, "tenant_id": "1", "type": "webhook", "name": "BMA", "active": "on"})
    hook = re.search(r"/hook/([\w-]+)", r.text).group(1)
    with m.SessionLocal() as db:
        src = db.get(m.Source, 1)
        assert src.config["tenant_id"] == "dir-1" and src.config["client_secret"] == "s3cret" and src.tenant_id == 1
        assert "s3cret" not in src.config_enc and "geheim123" not in db.get(m.Tenant, 1).accesskey_enc
    assert "s3cret" not in c.get("/sources/1/edit").text
    assert '<option value="news" selected>' in c.get("/tenants/1/rules/new").text, "Mitteilung ist die Vorgabe"

    r = c.post("/rules/save", data={"csrf": tok, "tenant_id": "1", "name": "Brand", "position": "10", "source_id": "",
                                    "match_subject": "alarm", "extract_regex": r"Stichwort:\s*(?P<stichwort>.+)\nOrt:\s*(?P<ort>.+)",
                                    "require_regex": "on", "kind": "alarm", "ric": "LZ1", "title_tpl": "{stichwort}",
                                    "text_tpl": "{subject} von {from} {geraet}", "address_tpl": "{ort}", "extra_params": "group_ids=1,2\naccesskey=boese",
                                    "stop": "on", "active": "on", "priority": "on"})
    assert "Regel gespeichert" in r.text
    assert "ungültig" in c.post("/rules/save", data={"csrf": tok, "tenant_id": "1", "name": "kaputt", "extract_regex": "("}).text

    body = "Stichwort: B2 Wohnungsbrand\nOrt: Musterstraße 1, Musterstadt\n"
    RULE = {"csrf": tok, "id": "1", "tenant_id": "1", "name": "Brand", "kind": "alarm", "match_subject": "alarm", "require_regex": "on",
            "extract_regex": "^Stichwort:\\s*(?P<stichwort>.+)$\r\n^Ort:\\s*(?P<ort>.+)$", "title_tpl": "{stichwort}",
            "text_tpl": "{subject} von {from} {geraet}", "address_tpl": "{ort}", "ric": "LZ1", "priority": "on",
            "extra_params": "group_ids=1,2\naccesskey=boese", "stop": "on", "active": "on", "t_from": "ls@x.de"}
    r = c.post("/rules/test", data=dict(RULE, t_subject="ALARM", t_body=body.replace("\n", "\r\n")))
    assert "Die Regel greift" in r.text and "B2 Wohnungsbrand" in r.text and "Musterstraße 1, Musterstadt" in r.text
    assert "greift bei der Beispielnachricht nicht" in c.post("/rules/test", data=dict(RULE, t_subject="Info", t_body=body)).text
    assert "greift bei der Beispielnachricht nicht" in c.post("/rules/test", data=dict(RULE, t_subject="Alarm", t_body="Stichwort: X")).text
    r = c.post("/rules/test", data=dict(RULE, name="NICHT SPEICHERN", extract_regex="(", t_subject="Alarm", t_body=body))
    assert "Zeile 1 ungültig" in r.text
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).name == "Brand", "Probelauf darf nichts speichern"
    # Live-Ansicht
    assert c.post("/rules/preview", data={k: v for k, v in RULE.items() if k != "t_from"}).json() == {"state": "nosample"}
    live = c.post("/rules/preview", data=dict(RULE, t_subject="ALARM", t_body=body, title_tpl="{stichwort} " + "x" * 60 + " {gibtsnicht}")).json()
    assert live["match"] and live["conditions"] == [{"label": "Betreff", "needle": "alarm", "terms": ["alarm"], "hit": "alarm", "ok": True}]
    multi = dict(RULE, match_subject="Einsatz; ALARM ;", match_from="@kreis.de;ls@x.de", t_subject="Probe-Alarm", t_body=body)
    live2 = c.post("/rules/preview", data=multi).json()
    assert live2["match"] and live2["conditions"][0]["hit"] == "ls@x.de" and live2["conditions"][1]["terms"] == ["Einsatz", "ALARM"]
    assert not c.post("/rules/preview", data=dict(multi, match_subject="Einsatz; Brand")).json()["match"]
    assert not c.post("/rules/preview", data=dict(multi, match_from="@kreis.de; @bma.de")).json()["match"]
    assert [e["ok"] for e in live["expressions"]] == [True, True] and live["expressions"][1]["groups"] == {"ort": "Musterstraße 1, Musterstadt"}
    title = live["fields"][0]
    assert title["length"] > 50 and len(title["value"]) == 50 and live["payload"]["title"] == title["value"]
    assert live["unknown"] == ["geraet", "gibtsnicht"] and "accesskey" not in live["payload"] and "body" not in live["placeholders"]
    live = c.post("/rules/preview", data=dict(RULE, t_subject="Info", t_body="Stichwort: X", extract_regex="^Stichwort: (?P<stichwort>.+)$\n(")).json()
    assert not live["match"] and live["conditions"][0]["ok"] is False and "Zeile 2" in live["form_error"]
    assert live["expressions"][0]["ok"] and live["expressions"][1]["error"]
    assert c.post("/rules/preview", data={"id": "1"}).status_code == 403
    page_html = c.get("/rules/1/edit").text
    assert 'id="rule-form"' in page_html and 'id="live"' in page_html and "rule_live.js" in page_html
    assert c.get("/static/rule_live.js").status_code == 200
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).name == "Brand", "Live-Ansicht darf nichts speichern"
    r = c.post("/rules/save", data=dict(RULE, t_subject="Alarm", t_body=body))  # mehrzeilige Ausdrücke speichern
    assert "Regel gespeichert" in r.text and "Die Regel greift" in r.text

    r = c.post(f"/hook/{hook}", json={"subject": "Alarm BMA", "body": body, "geraet": "BMZ-7"})
    assert r.json() == {"ok": True, "matched": 1}, r.text
    assert c.post(f"/hook/{hook}", json={"subject": "nix", "body": "x"}).json()["matched"] == 0
    assert c.post("/hook/falsch", json={}).status_code == 404
    assert "nix" in c.post("/sources/2/test", data={"csrf": tok}).text
    c.post(f"/hook/{hook}", data={"subject": "Formular", "geraet": "BMZ-7"})
    last = c.post("/sources/2/test", data={"csrf": tok}).text
    assert "Letzter Empfang" in last and "{geraet}" in last and "BMZ-7" in last
    import datetime as dt
    sources.TESTERS["m365"] = lambda cfg: {"message": "Verbindung in Ordnung", "items": [
        {"ts": dt.datetime(2026, 11, 10, 9, 0), "from": "ls@x.de", "subject": "Probealarm <b>", "preview": "Textanfang", "ref": "AAMk=1"}]}
    shown = c.post("/sources/1/test", data={"csrf": tok}).text
    assert "Probealarm &lt;b&gt;" in shown and "10.11.2026 10:00:00" in shown and "Textanfang" in shown
    sources.TESTERS["m365"] = lambda cfg: (_ for _ in ()).throw(RuntimeError("Ordner 'X' nicht gefunden"))
    assert "Test fehlgeschlagen" in c.post("/sources/1/test", data={"csrf": tok}).text

    # Regelvorschlag aus einer Nachricht
    assert 'name="ref" value="AAMk=1"' in shown and "Regel vorschlagen" in shown
    mail = ("Einsatznummer: 2026-004711\r\nEinsatzstichwort: B3 - Brand Gebäude\r\nStraße / Nr.: Hauptstr. 12\r\n"
            "Ort: 63679 Eichen\r\nBemerkung: Rauch aus Dachstuhl\r\nhttp://karte.example/1\r\n")
    sources.FETCHERS["m365"] = lambda cfg, ref: {"from": "leitstelle@kreis.example", "subject": "Alarmierung FF Eichen 10.11.2026 16:02", "body": mail}
    sug = c.post("/sources/1/suggest", data={"csrf": tok, "ref": "AAMk=1"}).text      # keine Vergleichsnachricht verfügbar
    assert 'name="match_subject" value=""' in sug and "nur diese eine Nachricht" in sug, "aus einer einzelnen Mail wird keine Betreff-Bedingung geraten"
    sources.TESTERS["m365"] = lambda cfg: {"message": "ok", "items": [
        {"ts": None, "from": "Leitstelle@kreis.example", "subject": "Alarmierung FF Eichen 10.11.2026 16:02", "preview": "", "ref": "1"},
        {"ts": None, "from": "leitstelle@kreis.example", "subject": "WG: Alarmierung FF Eichen 09.11.2026 03:12", "preview": "", "ref": "2"},
        {"ts": None, "from": "leitstelle@kreis.example", "subject": "AW: [extern] Alarmierung FF Eichen Probealarm", "preview": "", "ref": "3"},
        {"ts": None, "from": "newsletter@anders.example", "subject": "Ganz anderes Thema", "preview": "", "ref": "4"}]}
    sug = c.post("/sources/1/suggest", data={"csrf": tok, "ref": "AAMk=1"}).text
    assert "Vorschlag aus der Beispielnachricht" in sug and "Die Regel greift" in sug and '<option value="news" selected>' in sug
    assert "den 3 aktuelle Nachrichten dieses Absenders gemeinsam haben" in sug
    assert 'value="Alarmierung FF Eichen"' in sug and 'value="leitstelle@kreis.example"' in sug
    assert 'value="{einsatzstichwort}"' in sug and 'value="{strasse_nr}, {ort}"' in sug and "{bemerkung}" in sug
    assert "B3 - Brand Gebäude" in sug and "Hauptstr. 12, 63679 Eichen" in sug and "karte.example" not in sug.split("<form")[0]
    with m.SessionLocal() as db:
        assert db.query(m.Rule).count() == 1, "Vorschlag darf nicht automatisch gespeichert werden"
    # Betreff ohne Vorsätze; Bedingungen prüfen weiter den unveränderten Betreff
    assert rules.clean_subject("WG: AW: [extern] FW:  Sperrung  Hauptstr. ") == "Sperrung Hauptstr." and rules.clean_subject("[B3] Brand") == "[B3] Brand"
    assert rules.clean_subject("Fwd: [EXTERNAL] Re: Test [extern] bleibt") == "Test [extern] bleibt" and rules.clean_subject("") == ""
    with m.SessionLocal() as db:
        plain_rule = m.Rule(tenant_id=1, active=True, kind="news", push=True, ric="", ucr_ids="", group_ids="", priority=False, extra_params="",
                            match_from="", match_subject="WG:", match_body="", extract_regex="", require_regex=False,
                            title_tpl="{subject}", text_tpl="{subject_raw}", address_tpl="")
        seen_sub = rules.preview(plain_rule, {"from": "a@b.de", "subject": "WG: [extern] Vollsperrung Hauptstr.", "body": "x"})
        assert seen_sub["match"] and seen_sub["payload"]["title"] == "Vollsperrung Hauptstr." and seen_sub["payload"]["text"] == "WG: [extern] Vollsperrung Hauptstr."
    with m.SessionLocal() as db:   # leeres Stichwort: der bereinigte Betreff springt ein
        blank = m.Rule(tenant_id=1, active=True, kind="news", push=True, ric="", ucr_ids="", group_ids="", priority=False, extra_params="",
                       match_from="", match_subject="", match_body="", extract_regex="", require_regex=False,
                       title_tpl="{massnahme} {strasse}", text_tpl="x", address_tpl="")
        assert rules.preview(blank, {"from": "a", "subject": "WG: Sperrung Hauptstr.", "body": "x"})["payload"]["title"] == "Sperrung Hauptstr."
        assert rules.preview(blank, {"from": "a", "subject": "", "body": "x"})["payload"]["title"] == "Mitteilung"
    # Betreff nach dem Muster „Art (Teil, Teil, …)“: Regel muss für alle Nachrichten dieser Art gelten
    from app import suggest as sg
    S1 = "WG: verkehrsrechtliche Anordnung (Musterstadt, Eichen, In der Aue, Vollsperrung (Glasfaserausbau), Fa. Beispiel GmbH, 19.11.-18.12.2026)"
    S2 = "WG: verkehrsrechtliche Anordnung (Musterstadt, Neudorf, Dachsweg, Vollsperrung (Glasfaserausbau), Fa. Beispiel GmbH, 23.11.-05.12.2026)"
    S3 = "verkehrsrechtliche Anordnung (Musterstadt, Altdorf, Hagener Str., halbseitige Sperrung, Fa. Muster AG, 01.12.-03.12.2026)"
    assert sg.split_top_level("a, b (c, d), e") == ["a", "b (c, d)", "e"]
    shape = sg.structured_subject(S1)
    assert shape["names"] == ["stadt", "ortsteil", "strasse", "massnahme", "firma", "zeitraum"] and shape["head"] == "verkehrsrechtliche Anordnung"
    assert sg.structured_subject("Alarmierung FF Eichen 10.11.2026") is None and sg.structured_subject("Hinweis (kurz)") is None
    fwd_body = "Zur Info!\n\nVon: Amt <amt@stadt.example>\nGesendet: Freitag, 13. November 2026\nAn: Verteiler\nBetreff: verkehrsrechtliche Anordnung\n\nSehr geehrte Damen und Herren,\nanbei die AO."
    one = sg.suggest({"from": "amt@stadt.example", "subject": S1, "body": fwd_body})["fields"]      # ohne Vergleichsnachricht
    three = sg.suggest({"from": "amt@stadt.example", "subject": S1, "body": fwd_body}, [S2, S3])
    assert one["match_subject"] == "verkehrsrechtliche Anordnung" and three["fields"]["match_subject"] == "verkehrsrechtliche Anordnung"
    assert one["title_tpl"] == "{massnahme} {strasse}" and one["address_tpl"] == "{strasse}, {ortsteil}, {stadt}" and "{zeitraum}" in one["text_tpl"]
    sig = sg.suggest({"from": "amt@stadt.example", "subject": S1, "body": fwd_body + "\nTel: 02732 000\nE-Mail: amt@stadt.example\nURL: www.stadt.example"})["fields"]
    assert sig["extract_regex"] == one["extract_regex"] and "\n" not in sig["extract_regex"], "Signaturzeilen werden keine Ausdrücke"
    assert "(?P<von>" not in one["extract_regex"] and "(?P<gesendet>" not in one["extract_regex"], "Kopfzeilen der Weiterleitung sind keine Felder"
    assert one["name"] == "Vorschlag: verkehrsrechtliche Anordnung" and not any("keine Zeilen der Form" in n for n in three["notes"])
    with m.SessionLocal() as db:
        uni = m.Rule(tenant_id=1, active=True, kind="news", push=True, ric="", ucr_ids="", group_ids="", priority=False, extra_params="",
                     match_body="", require_regex=False, **one)
        outs = [rules.preview(uni, {"from": "Amt@stadt.example", "subject": sub, "body": fwd_body}) for sub in (S1, S2, S3, "AW: Einladung Sommerfest")]
        assert [o["match"] for o in outs] == [True, True, True, False], "eine Regel für alle Nachrichten dieser Art"
        assert [o["payload"]["title"] for o in outs[:3]] == ["Vollsperrung (Glasfaserausbau) In der Aue", "Vollsperrung (Glasfaserausbau) Dachsweg", "halbseitige Sperrung Hagener Str."]
        assert outs[1]["payload"]["address"] == "Dachsweg, Neudorf, Musterstadt" and outs[2]["payload"]["text"].startswith("Zeitraum: 01.12.-03.12.2026\nFirma: Fa. Muster AG")
        assert "WG:" not in outs[0]["payload"]["text"] and all(len(o["payload"]["title"]) <= 50 for o in outs[:3])
    # Regel gegen die letzten Nachrichten der Quelle prüfen
    stamp_ = dt.datetime(2026, 11, 13, 7, 35)
    sources.RECENT["m365"] = lambda cfg, count: [{"from": "amt@stadt.example", "subject": sub, "body": fwd_body, "date": "", "ts": stamp_}
                                                 for sub in (S1, S2, S3, "AW: Einladung Sommerfest")]
    FORM = {"csrf": tok, "tenant_id": "1", "name": "Anordnungen", "source_id": "1", "kind": "news", "stop": "on", "active": "on", **{k: v for k, v in one.items() if k != "name"}}
    chk = c.post("/rules/check", data=FORM).text
    assert "greift bei <strong>3 von 4</strong>" in chk and "halbseitige Sperrung Hagener Str." in chk and "Betreff passt nicht" in chk and "13.11.2026 08:35:00" in chk
    narrow = c.post("/rules/check", data=dict(FORM, match_subject="In der Aue")).text
    assert "greift bei <strong>1 von 4</strong>" in narrow and "lockere die Bedingungen" in narrow
    assert "braucht ein Postfach als Quelle" in c.post("/rules/check", data=dict(FORM, source_id="2")).text
    sources.RECENT["m365"] = lambda cfg, count: (_ for _ in ()).throw(RuntimeError("Graph-Fehler 502"))
    assert "konnten nicht geladen werden" in c.post("/rules/check", data=FORM).text
    with m.SessionLocal() as db:
        assert db.query(m.Rule).count() == 1, "die Prüfung speichert nichts"
    assert "Gegen die letzten Nachrichten prüfen" in c.get("/rules/1/edit").text

    # Einzelne Nachricht von Hand verarbeiten
    assert "Jetzt verarbeiten" in shown and "Testmodus ist an" in shown
    sources.FETCHERS["m365"] = lambda cfg, ref: {"id": "<mid-77>", "date": "", "from": "ls@x.de", "subject": "Alarm von Hand", "body": body}
    done = c.post("/sources/1/process", data={"csrf": tok, "ref": "AAMk=1"}).text
    assert "1 Regel hat gegriffen (Testmodus: nichts gesendet)" in done and "Alarm von Hand" in done
    with m.SessionLocal() as db:
        assert worker.already_processed(db, 1, "<mid-77>") is True, "von Hand verarbeitete Nachricht ist vorgemerkt"
    sources.FETCHERS["m365"] = lambda cfg, ref: {"id": "<mid-78>", "date": "", "from": "x@y.de", "subject": "Newsletter", "body": "nix"}
    assert "keine Regel passt" in c.post("/sources/1/process", data={"csrf": tok, "ref": "AAMk=2"}).text
    assert c.post("/sources/2/process", data={"csrf": tok}).status_code == 400
    hooksug = c.post("/sources/2/suggest", data={"csrf": tok}).text
    assert "Übergebene Felder" in hooksug and "{geraet}" in hooksug
    logs = c.get("/logs").text
    assert "Testmodus, nicht gesendet" in logs and "BMZ-7" in logs and "ignoriert" in logs
    assert "boese" not in logs and "geheim123" not in logs

    # Regel-Logik direkt
    with m.SessionLocal() as db:
        rule = db.get(m.Rule, 1)
        p = rules.build_payload(rule, rules.match_rule(rule, {"from": "a", "subject": "Alarm", "body": body}))
        assert p == {"title": "B2 Wohnungsbrand", "text": "Alarm von a", "address": "Musterstraße 1, Musterstadt",
                     "ric": "LZ1", "priority": "1", "group_ids": ["1", "2"]}, p
        # doppelte Nachricht wird nur einmal verarbeitet; das Alter spielt nur eine Rolle, wenn die Quelle ein Höchstalter hat
        import datetime as dt
        mail_src = db.get(m.Source, 1)
        assert worker.already_processed(db, 2, "abc") is False and worker.already_processed(db, 2, "abc") is True
        old = {"id": "o", "from": "a", "subject": "Alarm uralt", "body": body, "ts": dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)}
        assert worker.handle_message(db, mail_src, old) == 1, "ohne Höchstalter wird auch eine drei Tage alte Nachricht übergeben"
        mail_src.config = dict(mail_src.config, max_age=15); db.commit()
        assert worker.handle_message(db, mail_src, dict(old, subject="Alarm zu alt")) == 0
        fresh = dict(old, subject="Alarm frisch", ts=dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5))
        assert worker.handle_message(db, mail_src, fresh) == 1
        mail_src.config = dict(mail_src.config, max_age=0); db.commit()
    # Pause zwischen zwei automatischen Übergaben: Vorgabe 10 s, erste Nachricht sofort, nur nach einer Übergabe
    assert worker.send_delay({}) == 10 and worker.send_delay({"send_delay": 0}) == 0 and worker.send_delay({"send_delay": "25"}) == 25
    assert worker.send_delay({"send_delay": 9999}) == 300 and worker.send_delay({"send_delay": "x"}) == 10
    naps, real_poller, real_sleep = [], sources.POLLERS["m365"], worker.time.sleep
    now_ = dt.datetime.now(dt.timezone.utc)
    batch_ = [{"id": "p%d" % i, "from": "a", "subject": s, "body": body if hit else "nichts", "ts": now_}
              for i, (s, hit) in enumerate([("Alarm eins", True), ("Rundschreiben", False), ("Alarm zwei", True), ("Alarm drei", True)])]
    sources.POLLERS["m365"] = lambda cfg, state: (batch_, state)
    worker.time.sleep = naps.append
    try:
        assert worker.run_source(1)["new"] == 4 and naps == [10, 10], naps
        for item in batch_:
            item["id"] += "x"
        with m.SessionLocal() as db:
            src_ = db.get(m.Source, 1); src_.config = dict(src_.config, send_delay=0); db.commit()
        naps.clear()
        assert worker.run_source(1)["new"] == 4 and naps == [], "0 schaltet die Pause ab"
        with m.SessionLocal() as db:
            src_ = db.get(m.Source, 1); src_.config = dict(src_.config, send_delay=10); src_.last_poll = None; db.commit()
    finally:
        sources.POLLERS["m365"], worker.time.sleep = real_poller, real_sleep
    stale = c.get("/logs?status=veraltet").text
    assert "Alarm zu alt" in stale and "Höchstalter von 15 Minuten" in stale and "Alarm uralt" not in stale and "Alarm uralt" in c.get("/logs").text

    nokind = c.post("/rules/preview", data={k: v for k, v in dict(RULE, t_subject="Alarm", t_body=body).items() if k != "kind"}).json()  # ohne Angabe der Art
    assert nokind["kind"] == "news" and nokind["payload"]["news"] == "1"
    askind = c.post("/rules/preview", data=dict(RULE, kind="alarm", t_subject="Alarm", t_body=body)).json()
    assert askind["kind"] == "alarm" and "news" not in askind["payload"]

    # Testsendung von Hand: erst bestätigen, dann wirklich senden (auch im Testmodus)
    sent = []
    real_send = rules.send_divera
    rules.send_divera = lambda key, payload: sent.append((key, payload)) or (True, 'HTTP 200: {"success":true}')
    SEND = dict(RULE, name="NICHT SPEICHERN", t_subject="Alarm", t_body=body)
    ask = c.post("/rules/send-test", data=SEND)
    assert "Wirklich an DIVERA senden?" in ask.text and "Achtung, echter Alarm" in ask.text and "B2 Wohnungsbrand" in ask.text and not sent
    assert 'name="title_tpl" value="{stichwort}"' in ask.text and 'name="confirm" value="ja"' in ask.text
    assert "Mitteilung mit Push gesendet" in c.post("/rules/send-test", data=dict(SEND, kind="news")).text
    assert "Kein Empfänger angegeben" in c.post("/rules/send-test", data=dict(SEND, ric="", extra_params="")).text and not sent
    assert "greift bei der Beispielnachricht nicht" in c.post("/rules/send-test", data=dict(SEND, t_subject="Info", confirm="ja")).text and not sent
    assert "Beispielnachricht eintragen" in c.post("/rules/send-test", data={k: v for k, v in RULE.items() if k != "t_from"} | {"confirm": "ja"}).text and not sent
    done = c.post("/rules/send-test", data=dict(SEND, confirm="ja"))
    assert "An DIVERA gesendet." in done.text and len(sent) == 1 and sent[0][0] == "geheim123"
    assert sent[0][1]["title"] == "B2 Wohnungsbrand" and sent[0][1]["ric"] == "LZ1" and "news" not in sent[0][1]
    assert "Testsendung von Hand" in c.get("/logs").text and "ausgelöst von admin" in c.get("/logs").text
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).name == "Brand", "Testsendung darf die Regel nicht speichern"
    rules.send_divera = lambda key, payload: (False, "HTTP 403: Zugriff verweigert")
    assert "Senden fehlgeschlagen" in c.post("/rules/send-test", data=dict(SEND, confirm="ja")).text
    rules.send_divera = real_send

    # Empfänger aus DIVERA: Personen und Gruppen ankreuzen
    sample_pull = {"success": True, "data": {"cluster": {
        "consumer": {"501": {"firstname": "Max", "lastname": "Muster", "stdformat_name": "Muster, Max"}, "502": {"firstname": "Erika", "lastname": "Beispiel"}, "x": "kaputt"},
        "group": [{"id": 12, "name": "Löschzug 1"}, {"id": 13, "title": "Führung"}]}}}
    parsed = rules.parse_directory(sample_pull)
    assert parsed == {"persons": [{"id": 502, "name": "Erika Beispiel"}, {"id": 501, "name": "Muster, Max"}],
                      "groups": [{"id": 13, "name": "Führung"}, {"id": 12, "name": "Löschzug 1"}]}, parsed
    for bad in ({"success": False}, {"data": {"cluster": {}}}, []):
        try:
            rules.parse_directory(bad); raise SystemExit("kein Fehler bei " + str(bad))
        except RuntimeError:
            pass
    assert rules.id_list("5, 7,x,5,;DROP") == ["5", "7"] and rules.id_list(["3", "3", "a"]) == ["3"]
    assert "Noch keine Liste vorhanden" in c.get("/rules/1/edit").text
    seen_keys = []
    rules.fetch_directory = lambda key: seen_keys.append(key) or parsed
    r = c.post("/tenants/1/directory", data={"csrf": tok})
    assert "2 Personen und 2 Gruppen aus DIVERA geladen" in r.text and seen_keys == ["geheim123"]
    edit = c.get("/rules/1/edit").text
    assert 'name="ucr" value="501"' in edit and "Muster, Max" in edit and 'name="grp" value="12"' in edit
    PICK = dict(RULE, ric="", extra_params="", ucr=["501", "999", "boese"], grp=["12"], t_subject="Alarm", t_body=body)
    live3 = c.post("/rules/preview", data=PICK).json()
    assert live3["payload"]["user_cluster_relation_ids"] == ["501", "999"] and live3["payload"]["person"] == "501,999"
    assert live3["payload"]["group_ids"] == ["12"] and "ric" not in live3["payload"]
    # Mitteilungen über v2: ohne Push und gezielt an Personen oder Gruppen
    NEWS = dict(RULE, kind="news", extra_params="", t_subject="Alarm", t_body=body)
    v1 = c.post("/rules/preview", data=NEWS).json()                                   # mit RIC und Push: alter Weg
    assert v1["plan"]["route"] == "v1" and v1["payload"]["news"] == "1" and v1["payload"]["ric"] == "LZ1"
    one = c.post("/rules/preview", data=dict(NEWS, ric="", ucr=["501"], push="0")).json()
    assert one["payload"] == {"News": {"title": "B2 Wohnungsbrand", "text": "Alarm von ls@x.de", "notification_type": 4, "send_push": False,
                                       "address": "Musterstraße 1, Musterstadt", "send_sms": False, "send_call": False, "send_mail": False,
                                       "send_pager": False, "user_cluster_relation": [501]},
                              "instructions": {"user_cluster_relation": {"mapping": "id"}}}, one["payload"]
    assert one["plan"]["audience"] == "nur die angekreuzten Personen" and one["has_recipient"] and not one["plan"]["notes"]
    grp = c.post("/rules/preview", data=dict(NEWS, ric="", grp=["12", "13"], push="0")).json()   # Gruppen ohne Push: v2
    assert grp["payload"]["News"]["notification_type"] == 3 and grp["payload"]["News"]["group"] == [12, 13]
    assert grp["payload"]["News"]["send_push"] is False
    pv1 = c.post("/rules/preview", data=dict(NEWS, ric="", ucr=["501"], grp=["12"])).json()        # mit Push: immer alter Weg
    assert pv1["plan"]["route"] == "v1" and pv1["payload"]["person"] == "501" and pv1["payload"]["user_cluster_relation_ids"] == ["501"]
    assert pv1["payload"]["group_ids"] == ["12"] and pv1["payload"]["news"] == "1" and pv1["has_recipient"]
    alle = c.post("/rules/preview", data=dict(NEWS, push="0", extra_params="group_ids=1")).json()  # ohne Push, nur RIC
    assert alle["payload"]["News"]["notification_type"] == 2 and "group" not in alle["payload"]["News"] and len(alle["plan"]["notes"]) == 2
    both = c.post("/rules/preview", data=dict(NEWS, ric="", ucr=["501"], grp=["12"], push="0")).json()
    assert both["payload"]["News"]["notification_type"] == 4 and "group" not in both["payload"]["News"] and both["plan"]["notes"]
    assert c.post("/rules/preview", data=dict(NEWS, kind="alarm", push="0", ucr=["501"])).json()["plan"]["route"] == "v1", "Alarm bleibt beim alten Weg"
    import httpx as _hx
    v2wire = {}
    class _R2:
        status_code, text = 200, '{"success":true}'
        def json(self): return {"success": True}
    def _post2(url, params=None, data=None, json=None, timeout=None):
        v2wire.update(url=url, json=json, data=data, params=params); return _R2()
    keep_post, rules.httpx.post = rules.httpx.post, _post2
    assert rules.send_divera("k", one["payload"])[0] and v2wire["url"].endswith("/api/v2/news") and v2wire["data"] is None
    assert v2wire["json"]["News"]["user_cluster_relation"] == [501] and v2wire["params"] == {"accesskey": "k"}
    rules.httpx.post = keep_post
    # v2 braucht den persönlichen Accesskey
    assert one["user_key"] is False
    class _R403:
        status_code, text = 403, '{"name":"Forbidden","message":"Nicht autorisiert"}'
        def json(self): return {"name": "Forbidden"}
    rules.httpx.post = lambda *a, **k: _R403()
    ok403, det403 = rules.send_divera("k", one["payload"])
    assert not ok403 and det403.startswith("HTTP 403")
    with m.SessionLocal() as db:
        t1 = db.get(m.Tenant, 1)
        assert "weil kein persönlicher Accesskey hinterlegt ist" in rules.refusal_hint(t1, one["payload"], det403)
        assert rules.refusal_hint(t1, {"title": "x"}, det403) == "" and rules.refusal_hint(t1, one["payload"], "HTTP 200: ok") == ""
        t1.accesskey_user_enc = "x"
        assert "trotzdem abgelehnt" in rules.refusal_hint(t1, one["payload"], det403)
    rules.httpx.post = keep_post
    # Schlüsselprüfung
    class _G:
        def __init__(self, code, data): self.status_code, self._d, self.text = code, data, "x"
        def json(self): return self._d
    keep_get = rules.httpx.get
    rules.httpx.get = lambda url, params=None, timeout=None: (_G(200, {"success": True, "data": {"user": {"firstname": "Gate", "lastname": "Way"}, "cluster": {"consumer": {"1": {}, "2": {}}}}})
                                                                if params["accesskey"] == "geheim123" else _G(403, {"message": "Nicht autorisiert"}))
    kc = c.post("/tenants/1/keycheck", data={"csrf": tok}).text
    assert "angenommen (HTTP 200)" in kc and "Benutzer: Gate Way, 2 Personen sichtbar" in kc and "nicht hinterlegt" in kc and "geheim123" not in kc
    assert rules.check_key("falsch") == {"status": 403, "ok": False, "info": "Nicht autorisiert"}
    rules.httpx.get = keep_get
    used = []
    rules.send_divera = lambda key, payload: used.append(key) or (True, "ok")
    c.post("/rules/send-test", data=dict(NEWS, ric="", ucr=["501"], push="0", confirm="ja"))
    assert used == ["geheim123"], "ohne persönlichen Schlüssel wird der Einheiten-Schlüssel versucht"
    r = c.post("/tenants/save", data={"csrf": tok, "id": "1", "name": "FF Musterstadt", "accesskey_user": "persoenlich456", "active": "on", "test_mode": "on"})
    assert "persoenlich456" not in r.text and "persoenlich456" not in c.get("/tenants/1/edit").text
    c.post("/rules/send-test", data=dict(NEWS, ric="", ucr=["501"], push="0", confirm="ja"))
    c.post("/rules/send-test", data=dict(NEWS, confirm="ja"))   # alter Weg mit RIC
    assert used == ["geheim123", "persoenlich456", "geheim123"], used
    assert c.post("/rules/preview", data=dict(NEWS, ric="", ucr=["501"], push="0")).json()["user_key"] is True
    rules.send_divera = real_send
    askn = c.post("/rules/send-test", data=dict(NEWS, ric="", ucr=["501"], push="0")).text
    assert "Mitteilung ohne Push gesendet" in askn and "nur die angekreuzten Personen" in askn and "Muster, Max" in askn
    assert "Geht an alle Mitglieder der Einheit" in c.post("/rules/send-test", data=dict(NEWS, ric="", push="0")).text
    c.post("/rules/save", data=dict(NEWS, ric="", ucr=["501"], push="0", t_subject="", t_from=""))
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).push is False
    assert "Mitteilung ohne Push" in c.get("/tenants/1").text and '<option value="0" selected>' in c.get("/rules/1/edit").text
    c.post("/rules/save", data=dict(RULE, t_subject="", t_from=""))
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).push is True and db.get(m.Rule, 1).kind == "alarm"

    # Übertragung: Listen als name[]=wert, damit bei DIVERA ein Array ankommt
    import httpx as _httpx
    wire = {}
    class _Resp:
        status_code, text = 200, '{"success":true}'
        def json(self): return {"success": True}
    def _post(url, params=None, data=None, timeout=None):
        wire.update(body=bytes(_httpx.Request("POST", url, data=data).read()).decode(), params=params); return _Resp()
    real_post, rules.httpx.post = rules.httpx.post, _post
    assert rules.send_divera("k", live3["payload"])[0]
    rules.httpx.post = real_post
    from urllib.parse import parse_qsl
    sent_pairs = parse_qsl(wire["body"])
    assert ("user_cluster_relation_ids[]", "501") in sent_pairs and ("user_cluster_relation_ids[]", "999") in sent_pairs, sent_pairs
    assert ("group_ids[]", "12") in sent_pairs and ("person", "501,999") in sent_pairs and ("title", "B2 Wohnungsbrand") in sent_pairs
    assert wire["params"] == {"accesskey": "k"} and "accesskey" not in wire["body"]
    assert live3["persons"] == ["Muster, Max", "ID 999"] and live3["groups"] == ["Löschzug 1"] and live3["has_recipient"]
    assert not c.post("/rules/preview", data=dict(RULE, ric="", extra_params="", t_subject="Alarm", t_body=body)).json()["has_recipient"]
    saved = c.post("/rules/save", data=PICK).text
    assert 'value="501" checked' in saved and "nicht mehr in der DIVERA-Liste" in saved and 'value="502" checked' not in saved
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).ucr_ids == "501,999" and db.get(m.Rule, 1).group_ids == "12"
    c.post("/rules/save", data=dict(RULE, t_subject="", t_from=""))  # Auswahl wieder leeren, RIC zurück
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).ucr_ids == "" and db.get(m.Rule, 1).ric == "LZ1"
    rules.fetch_directory = lambda key: (_ for _ in ()).throw(RuntimeError("DIVERA lehnt den Accesskey für diese Abfrage ab (HTTP 403)."))
    assert "konnten nicht geladen werden" in c.post("/tenants/1/directory", data={"csrf": tok}).text

    # Manueller Abruf je Löschgruppe
    calls = []
    def fake_poll(cfg, state):
        calls.append(cfg["mailbox"])
        now = dt.datetime.now(dt.timezone.utc)
        return [{"id": "m-1", "from": "ls@x.de", "subject": "Alarm manuell", "body": body, "date": "", "ts": now}], {"since": "x"}
    sources.POLLERS["m365"] = fake_poll
    home = c.get("/tenants").text
    assert "Nächster Abruf" in home and "läuft gerade an" in home and "alle 30 Sekunden" in home and 'http-equiv="refresh"' in home
    assert 'http-equiv="refresh"' not in c.get("/logs").text
    assert "Jetzt abrufen" in home and 'action="/tenants/1/poll"' in home
    r = c.post("/tenants/1/poll", data={"csrf": tok, "back": "list"})
    assert "1 Postfach abgerufen, 1 neue Nachricht." in r.text and calls == ["a@b.de"] and "Alarm manuell" not in r.text
    assert "Letzte Ereignisse" not in r.text and "Alarm manuell" in c.get("/logs").text, "Ereignisse stehen nur noch im Protokoll"
    assert "läuft gerade an" not in r.text and re.search(r"<td>\s*\d\d\.\d\d\.\d{4} \d\d:\d\d:\d\d\s*<br><span class=\"hint\">alle 30", r.text), "nächster Abruf als Uhrzeit"
    again = c.post("/tenants/1/poll", data={"csrf": tok}).text
    assert "0 neue Nachrichten" in again and "nach dem Anlegen oder letzten Speichern" in again, "dieselbe Nachricht nicht doppelt"
    sources.POLLERS["m365"] = lambda cfg, state: (_ for _ in ()).throw(RuntimeError("kaputt"))
    assert "Fehler bei: Leitstelle" in c.post("/tenants/1/poll", data={"csrf": tok, "back": "home"}).text
    assert c.post("/tenants/1/poll", data={}).status_code == 403

    assert sources.html_to_text("<p>Hallo<br>Welt &amp; Co</p><style>x</style>") == "Hallo\nWelt & Co"
    assert rules.render("{a}-{fehlt}-{a.__class__}", {"a": "x"}) == "x--{a.__class__}"

    r = c.post("/users/save", data={"csrf": tok, "username": "zwei", "password": "kurz"})
    assert "mindestens 12" in r.text
    c.post("/users/save", data={"csrf": tok, "username": "zwei", "password": "lang-genug-12345"})
    assert "zwei" in c.get("/users").text

    hilfe = c.get("/help").text
    assert "In sieben Schritten" in hilfe and "Häufige Fragen" in hilfe and hilfe.count("<details>") >= 20 and 'href="/help"' in hilfe

    # ---------- Berechtigungen ----------
    from app import access
    with m.SessionLocal() as db:
        admin = db.query(m.User).filter_by(username="admin").one()
        assert admin.perms is None and access.role_of(admin) == "Administrator" and access.sees_all(admin), "altes Konto bleibt Administrator"
        zwei = db.query(m.User).filter_by(username="zwei").one()
        assert access.perms_of(zwei) == {"tenants": 1, "sources": 0, "rules": 0, "logs": 0, "users": 0, "send": False} and not access.sees_all(zwei)
    assert access.clean({"tenants": 0, "sources": 7, "logs": 2, "users": 3, "send": 1}) == {"tenants": 1, "sources": 0, "rules": 0, "logs": 0, "users": 0, "send": True}
    assert access.clean({"users": 1})["users"] == 1, "Stufe „eigene Löschgruppen“"

    c.post("/tenants/save", data={"csrf": tok, "name": "Andere Wehr", "accesskey": "andererkey", "active": "on", "test_mode": "on"})
    c.post("/rules/save", data={"csrf": tok, "tenant_id": "2", "name": "Fremdregel", "match_subject": "alarm", "active": "on", "stop": "on"})
    c.post("/hook/%s" % hook, json={"subject": "Alarm Eigen", "body": body})
    with m.SessionLocal() as db:
        db.add(m.Log(tenant_id=2, tenant_name="Andere Wehr", subject="GEHEIM-FREMD", status="test")); db.commit()
        other_rule = db.query(m.Rule).filter_by(name="Fremdregel").one().id
    form_html = c.get("/users/new").text
    assert 'name="p_rules"' in form_html and "Administrator: darf alles" in form_html and 'name="tenant" value="2"' in form_html and "users.js" in form_html
    VIEW = {"csrf": tok, "p_tenants": "1", "p_sources": "1", "p_rules": "1", "p_logs": "1", "p_users": "0"}
    c.post("/users/save", data=dict(VIEW, username="leser", password="leser-passwort-1", tenant=["1"]))
    c.post("/users/save", data=dict(VIEW, username="bearb", password="bearb-passwort-1", p_sources="2", p_rules="2", p_send="on", tenant=["1"]))
    c.post("/users/save", data=dict(VIEW, username="eigen", password="eigen-passwort-1", p_rules="2", p_logs="0", all_tenants="on"))
    listing = c.get("/users").text
    assert "Betrachter" in listing and "Bearbeiter" in listing and "Angepasst" in listing and "FF Musterstadt" in listing
    with m.SessionLocal() as db:
        leser = db.query(m.User).filter_by(username="leser").one()
        assert access.role_of(leser) == "Betrachter" and access.tenant_ids(leser) == {1} and not access.sees_all(leser)
        leser_id, admin_id = leser.id, db.query(m.User).filter_by(username="admin").one().id
    # wer Rechte verwaltet, sieht immer alles; der letzte Verwalter lässt sich nicht entmachten
    c.post("/users/save", data=dict(VIEW, username="chef2", password="chef2-passwort-1", p_users="2", tenant=["1"]))
    with m.SessionLocal() as db:
        chef2 = db.query(m.User).filter_by(username="chef2").one()
        assert chef2.all_tenants is True and access.sees_all(chef2); chef2_id = chef2.id
    c.post(f"/users/{chef2_id}/delete", data={"csrf": tok})
    r = c.post("/users/save", data=dict(VIEW, id=str(admin_id)))
    assert "mindestens ein Benutzer übrig bleiben" in r.text
    with m.SessionLocal() as db:
        assert db.get(m.User, admin_id).perms is None, "Admin unverändert"
    assert "Leer lassen" in c.post("/users/save", data=dict(VIEW, id=str(leser_id), password="kurz", tenant=["1"])).text

    def login(name, password):
        client = TestClient(app, base_url="http://testserver")
        t = csrf(client.get("/login").text)
        page_ = client.post("/login", data={"csrf": t, "username": name, "password": password})
        return client, csrf(page_.text), page_.text

    # Übersicht für Administratoren: wer angemeldet ist, Erfolg und Fehler
    adm = c.get("/").text
    assert "Angemeldet" in adm and "Meldungen" in adm and "erfolgreich<br>in 24 Stunden" in adm and "Je Löschgruppe, letzte 7 Tage" in adm
    with m.SessionLocal() as db:
        ov = __import__("app.main", fromlist=["x"]).admin_overview(db, m.utcnow())
        assert ov["online"] == 1 and [p["name"] for p in ov["people"] if p["online"]] == ["admin"]
        total = ov["windows"][2][1]
        assert total["gesendet"] >= 1 and total["fehler"] >= 1 and total["test"] >= 1 and total == ov["windows"][0][1]
        assert dict(ov["per_tenant"])["FF Musterstadt"]["gesendet"] == total["gesendet"]

    # Betrachter, nur Löschgruppe 1
    v, vt, home = login("leser", "leser-passwort-1")
    assert "FF Musterstadt" in home and "Andere Wehr" not in home and "Löschgruppe anlegen" not in home and "Jetzt abrufen" not in home
    assert "GEHEIM-FREMD" not in home and "Alarm Eigen" in home and "Letzte Meldungen an DIVERA" in home and "Alarm senden" not in home and ">Benutzer<" not in home and "Mein Konto" in home
    assert "Angemeldet" not in home and "in 24 Stunden" not in home, "Übersicht nur für Administratoren"
    with m.SessionLocal() as db:
        ov = __import__("app.main", fromlist=["x"]).admin_overview(db, m.utcnow())
        assert ov["online"] == 2 and {p["name"] for p in ov["people"] if p["online"]} == {"admin", "leser"}
        leser_now = db.query(m.User).filter_by(username="leser").one()
        assert leser_now.last_login is not None
        leser_now.last_seen = m.utcnow() - __import__("datetime").timedelta(minutes=20); db.commit()
        assert __import__("app.main", fromlist=["x"]).admin_overview(db, m.utcnow())["online"] == 1, "nach 15 Minuten ohne Aktivität nicht mehr angemeldet"
    assert v.get("/tenants/2").status_code == 404 and v.get(f"/rules/{other_rule}/edit").status_code == 404
    t1 = v.get("/tenants/1").text
    assert "Löschgruppe bearbeiten" not in t1 and "Regel anlegen" not in t1 and "Schlüssel prüfen" not in t1 and "/hook/" not in t1
    assert "Empfänger aus DIVERA laden" not in t1 and "Verbindung testen" in t1 and "Löschen" not in t1 and "/sources/new" not in t1
    for url in ("/tenants/1/edit", "/tenants/new", "/tenants/1/rules/new", "/sources/1/edit", "/users", "/users/new"):
        resp = v.get(url); assert resp.status_code == 403 and "Keine Berechtigung" in resp.text, url
    for url, data in (("/tenants/save", {"id": "1", "name": "Gekapert"}), ("/rules/save", dict(RULE)), ("/rules/1/delete", {}),
                      ("/rules/send-test", dict(RULE, t_subject="Alarm", t_body=body, confirm="ja")), ("/tenants/1/poll", {}),
                      ("/sources/1/process", {"ref": "x"}), ("/sources/1/delete", {}), ("/sources/2/token", {}), ("/sources/1/suggest", {"ref": "x"}),
                      ("/tenants/1/directory", {}), ("/tenants/1/keycheck", {}), ("/tenants/1/delete", {}),
                      ("/users/save", dict(VIEW, id=str(leser_id), p_users="2")), (f"/users/{admin_id}/delete", {})):
        resp = v.post(url, data=dict(data, csrf=vt)); assert resp.status_code == 403, (url, resp.status_code)
    with m.SessionLocal() as db:
        assert db.get(m.Tenant, 1).name == "FF Musterstadt" and db.get(m.Rule, 1) is not None and db.get(m.User, admin_id) is not None
        assert access.perms_of(db.get(m.User, leser_id))["users"] == 0
    ruleview = v.get("/rules/1/edit").text
    assert "Nur Ansicht" in ruleview and ">Speichern<" not in ruleview and "Testweise an DIVERA senden" not in ruleview and "Prüfen ohne Speichern" in ruleview
    assert v.post("/rules/preview", data=dict(RULE, csrf=vt, t_subject="Alarm", t_body=body)).json()["match"] is True
    assert v.post("/rules/preview", data=dict(RULE, csrf=vt, id=str(other_rule), t_subject="Alarm", t_body=body)).status_code == 404
    assert v.post("/rules/preview", data={"csrf": vt, "tenant_id": "2", "name": "x", "t_subject": "a"}).status_code == 404
    vlogs = v.get("/logs").text
    assert "Alarm Eigen" in vlogs and "GEHEIM-FREMD" not in vlogs and "Andere Wehr" not in vlogs
    assert "GEHEIM-FREMD" not in v.get("/logs?tenant=2").text
    stest = v.post("/sources/2/test", data={"csrf": vt}).text
    assert "Letzter Empfang" in stest and "Regel daraus vorschlagen" not in stest and "/hook/" not in stest
    assert "stimmt nicht" in v.post("/account", data={"csrf": vt, "current": "falsch", "password": "neues-passwort-12"}).text
    other_device, _, _ = login("leser", "leser-passwort-1")
    assert other_device.get("/tenants", follow_redirects=False).status_code == 200
    assert "Passwort geändert" in v.post("/account", data={"csrf": vt, "current": "leser-passwort-1", "password": "neues-passwort-12"}).text
    assert v.get("/tenants", follow_redirects=False).status_code == 200, "das eigene Gerät bleibt angemeldet"
    assert other_device.get("/tenants", follow_redirects=False).status_code == 303, "andere Geräte sind abgemeldet"
    assert "Löschgruppen" in login("leser", "neues-passwort-12")[2]

    # Bearbeiter, nur Löschgruppe 1
    e, et, _ = login("bearb", "bearb-passwort-1")
    e1 = e.get("/tenants/1").text
    assert "Regel anlegen" in e1 and "Jetzt abrufen" in e1 and "/hook/" in e1 and "Löschgruppe bearbeiten" not in e1
    assert "Regel gespeichert" in e.post("/rules/save", data=dict(RULE, csrf=et, name="Vom Bearbeiter", t_subject="Alarm", t_body=body)).text
    assert e.post("/rules/save", data={"csrf": et, "tenant_id": "2", "name": "Eingeschleust"}).status_code == 404
    assert e.post("/rules/save", data=dict(RULE, csrf=et, id=str(other_rule))).status_code == 404
    assert e.post("/sources/save", data={"csrf": et, "tenant_id": "2", "type": "webhook", "name": "Fremd"}).status_code == 404
    assert e.post("/tenants/2/poll", data={"csrf": et}).status_code == 404
    assert e.post("/rules/save", data=dict(RULE, csrf=et, source_id="99")).status_code == 404
    assert e.get("/tenants/1/edit").status_code == 403 and e.get("/users").status_code == 403
    with m.SessionLocal() as db:
        assert db.get(m.Rule, 1).name == "Vom Bearbeiter" and db.query(m.Rule).filter_by(name="Eingeschleust").count() == 0
        assert db.get(m.Rule, other_rule).name == "Fremdregel"

    # Angepasst: Regeln bearbeiten, kein Protokoll, alle Löschgruppen
    g, gt, ghome = login("eigen", "eigen-passwort-1")
    assert "Andere Wehr" in ghome and ">Protokoll<" not in ghome and 'href="/logs"' not in ghome
    assert g.get("/logs").status_code == 403 and g.get(f"/rules/{other_rule}/edit").status_code == 200
    assert "Protokoll dieser Löschgruppe" not in g.get("/tenants/2").text

    # Löschgruppen-Verwalter: verwaltet nur Benutzer der eigenen Löschgruppen und vergibt höchstens die eigenen Rechte
    UA = {"csrf": tok, "p_tenants": "1", "p_sources": "2", "p_rules": "2", "p_logs": "1", "p_users": "1", "p_send": "on"}
    c.post("/users/save", data=dict(UA, username="lgv", password="lgv-passwort-123", tenant=["1"]))
    c.post("/users/save", data=dict(VIEW, username="gemischt", password="gemischt-passwort-1", tenant=["1", "2"]))
    assert "Löschgruppen-Verwalter" in c.get("/users").text and 'value="1" ' in c.get("/users/new").text.split('name="p_users"')[1].split("</select>")[0]
    u, ut, uhome = login("lgv", "lgv-passwort-123")
    assert 'href="/users">Benutzer</a>' in uhome and 'href="/settings"' not in uhome and "Zugänge für deine Löschgruppen" in uhome
    assert u.get("/settings").status_code == 403 and u.get("/backup").status_code == 403
    ulist = u.get("/users").text
    assert "Du verwaltest die Benutzer von: <strong>FF Musterstadt</strong>" in ulist
    for name in ("leser", "bearb", "lgv"):
        assert f"<strong>{name}</strong>" in ulist, name
    for name in ("admin", "eigen", "gemischt"):
        assert f"<strong>{name}</strong>" not in ulist, name
    unew = u.get("/users/new").text
    assert "Administrator: darf alles" not in unew and "Löschgruppen-Verwalter: wie Bearbeiter" in unew
    assert 'value="2"' not in unew.split('name="p_users"')[1].split("</select>")[0] and 'value="2"' not in unew.split('name="p_tenants"')[1].split("</select>")[0]
    assert 'name="tenant" value="1"' in unew and 'name="tenant" value="2"' not in unew and "Alle Löschgruppen, auch künftig" not in unew
    UV = dict(VIEW, csrf=ut)
    assert "gespeichert" in u.post("/users/save", data=dict(UV, username="kamerad", password="kamerad-passwort-1", tenant=["1"])).text
    with m.SessionLocal() as db:
        kam = db.query(m.User).filter_by(username="kamerad").one()
        assert kam.tenant_ids == "1" and kam.all_tenants is False and access.role_of(kam) == "Betrachter"
        kam_id, gem_id, eig_id = kam.id, db.query(m.User).filter_by(username="gemischt").one().id, db.query(m.User).filter_by(username="eigen").one().id
        lgv_id = db.query(m.User).filter_by(username="lgv").one().id
    attempts = [(dict(UV, username="x1", password="x1-passwort-1234", p_users="2", tenant=["1"]), "Zu hoch: Benutzer und Rechte"),
                (dict(UV, username="x2", password="x2-passwort-1234", p_tenants="2", tenant=["1"]), "Zu hoch: Löschgruppen und Schlüssel"),
                (dict(UV, username="x3", password="x3-passwort-1234", tenant=["2"]), "mindestens eine deiner eigenen Löschgruppen"),
                (dict(UV, username="x4", password="x4-passwort-1234", tenant=["1", "2"]), "mindestens eine deiner eigenen Löschgruppen"),
                (dict(UV, username="x5", password="x5-passwort-1234"), "mindestens eine deiner eigenen Löschgruppen"),
                (dict(UV, username="x6", password="x6-passwort-1234", all_tenants="on", tenant=["1"]), "„Alle Löschgruppen“ darfst du nicht vergeben")]
    for data_, expected in attempts:
        assert expected in u.post("/users/save", data=data_).text, expected
    with m.SessionLocal() as db:
        assert db.query(m.User).filter(m.User.username.in_(["x1", "x2", "x3", "x4", "x5", "x6"])).count() == 0
    for uid_ in (admin_id, eig_id, gem_id, lgv_id):
        assert u.get(f"/users/{uid_}/edit").status_code == 404
        assert u.post("/users/save", data=dict(UV, id=str(uid_), tenant=["1"])).status_code == 404
        assert u.post(f"/users/{uid_}/invite", data={"csrf": ut}).status_code == 404
        if uid_ != lgv_id:
            assert u.post(f"/users/{uid_}/delete", data={"csrf": ut}).status_code == 404
    assert "nicht selbst löschen" in u.post(f"/users/{lgv_id}/delete", data={"csrf": ut}).text
    with m.SessionLocal() as db:
        assert db.get(m.User, admin_id).perms is None and db.get(m.User, gem_id).tenant_ids == "1,2" and access.is_admin(db.get(m.User, admin_id))
    assert u.get(f"/users/{leser_id}/edit").status_code == 200
    assert "gespeichert" in u.post("/users/save", data=dict(UV, id=str(kam_id), p_users="1", p_rules="2", tenant=["1"])).text
    with m.SessionLocal() as db:
        assert access.perms_of(db.get(m.User, kam_id))["users"] == 1
        assert access.limit_to(db.get(m.User, kam_id), access.clean({"send": True})) == ["Von Hand an DIVERA senden"]
        assert access.limit_to(db.get(m.User, admin_id), dict(access.PRESETS["admin"])) == []
    assert "Benutzer gelöscht" in u.post(f"/users/{kam_id}/delete", data={"csrf": ut}).text
    assert c.post(f"/users/{gem_id}/delete", data={"csrf": tok}).status_code == 200

    # ---------- E-Mail-Adresse und Einladung ----------
    from app import mailer
    assert e.get("/settings").status_code == 403 and e.post("/settings", data={"csrf": et}).status_code == 403
    assert mailer.valid_address("a.b@wehr.example") and not mailer.valid_address("a@b") and not mailer.valid_address("a@b.de\nBcc: x@y.de")
    assert not mailer.valid_address("Name <a@b.de>") and not mailer.valid_address("a@b.de, c@d.de")
    NEWU = dict(VIEW, tenant=["1"])
    assert "noch nicht eingerichtet" in c.get("/users/new").text and "nicht eingerichtet" in c.get("/settings").text
    assert "noch nicht eingerichtet" in c.post("/users/save", data=dict(NEWU, username="neu1", email="neu1@wehr.example", send_invite="on")).text
    assert "Passwort vergeben oder die Einladung" in c.post("/users/save", data=dict(NEWU, username="neu1", email="neu1@wehr.example")).text
    assert "Absenderadresse ist ungültig" in c.post("/settings", data={"csrf": tok, "smtp_host": "mail.example", "mail_from": "kaputt"}).text
    assert "http:// oder https://" in c.post("/settings", data={"csrf": tok, "smtp_host": "mail.example", "mail_from": "gw@wehr.example", "base_url": "gateway"}).text
    SMTP = {"csrf": tok, "smtp_host": "mail.wehr.example", "smtp_port": "", "smtp_security": "starttls", "smtp_user": "gw", "smtp_password": "smtp-geheim",
            "mail_from": "gw@wehr.example", "base_url": "https://gw.wehr.example"}
    saved_page = c.post("/settings", data=SMTP).text
    assert "Einstellungen gespeichert" in saved_page and "eingerichtet" in saved_page and "smtp-geheim" not in saved_page
    with m.SessionLocal() as db:
        assert "smtp-geheim" not in db.get(m.Setting, "smtp_password").value and mailer.load(db)["smtp_password"] == "smtp-geheim"
    c.post("/settings", data={k: v for k, v in SMTP.items() if k != "smtp_password"})
    with m.SessionLocal() as db:
        assert mailer.load(db)["smtp_password"] == "smtp-geheim", "leeres Passwortfeld behält das gespeicherte"

    # echter Versandweg gegen einen nachgebildeten Mailserver
    import smtplib
    class FakeSMTP:
        calls = []
        def __init__(self, host, port, timeout=None): FakeSMTP.calls.append(("connect", host, port))
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context=None): FakeSMTP.calls.append(("starttls",))
        def login(self, user, password): FakeSMTP.calls.append(("login", user, password))
        def send_message(self, msg): FakeSMTP.calls.append(("send", msg["From"], msg["To"], msg["Subject"], msg.get_content()))
    real_smtp, smtplib.SMTP = smtplib.SMTP, FakeSMTP
    r = c.post("/settings", data=dict(SMTP, send_test="1", test_to="admin@wehr.example"))
    assert "Testnachricht an admin@wehr.example verschickt" in r.text
    assert FakeSMTP.calls[:3] == [("connect", "mail.wehr.example", 587), ("starttls",), ("login", "gw", "smtp-geheim")]
    assert FakeSMTP.calls[3][1:4] == ("DIVERA Gateway <gw@wehr.example>", "admin@wehr.example", "Testnachricht vom DIVERA Gateway")
    class BadSMTP(FakeSMTP):
        def login(self, user, password): raise smtplib.SMTPAuthenticationError(535, b"nein")
    smtplib.SMTP = BadSMTP
    assert "Benutzername oder Passwort abgelehnt" in c.post("/settings", data=dict(SMTP, send_test="1", test_to="admin@wehr.example")).text
    smtplib.SMTP = real_smtp

    outbox = []
    real_deliver = mailer.deliver
    mailer.deliver = lambda settings, to, subject, body: outbox.append((to, subject, body))
    assert "ungültig" in c.post("/users/save", data=dict(NEWU, username="neu1", email="kein-at", send_invite="on")).text
    assert "fehlt die E-Mail-Adresse" in c.post("/users/save", data=dict(NEWU, username="neu1", send_invite="on")).text
    r = c.post("/users/save", data=dict(NEWU, username="neu1", email="neu1@wehr.example", send_invite="on"))
    assert "Die Einladung wurde an neu1@wehr.example geschickt" in r.text and "Einladung offen" in r.text and len(outbox) == 1
    to, subject, mailbody = outbox[0]
    assert to == "neu1@wehr.example" and "Benutzername: neu1" in mailbody and "admin hat für dich" in mailbody and "48 Stunden" in mailbody
    link = re.search(r"https://gw\.wehr\.example/invite/([\w-]+)", mailbody)
    assert link and "Passwort:" not in mailbody, "die Mail enthält einen Link, kein Passwort"
    token1 = link.group(1)
    with m.SessionLocal() as db:
        neu1 = db.query(m.User).filter_by(username="neu1").one()
        assert neu1.invite_hash and token1 not in neu1.invite_hash and neu1.email == "neu1@wehr.example"; neu1_id = neu1.id
    pub = TestClient(app, base_url="http://testserver")          # nicht angemeldet
    inv = pub.get(f"/invite/{token1}").text
    assert "Hallo <strong>neu1</strong>" in inv and "ungültig oder abgelaufen" in pub.get("/invite/falsch").text
    pt = csrf(inv)
    assert pub.post(f"/invite/{token1}", data={"password": "ein-neues-passwort", "repeat": "ein-neues-passwort"}).status_code == 403
    assert "beide Eingaben müssen gleich sein" in pub.post(f"/invite/{token1}", data={"csrf": pt, "password": "ein-neues-passwort", "repeat": "anders-anders-12"}).text
    assert "mindestens 12" in pub.post(f"/invite/{token1}", data={"csrf": pt, "password": "kurz", "repeat": "kurz"}).text
    done_inv = pub.post(f"/invite/{token1}", data={"csrf": pt, "password": "ein-neues-passwort", "repeat": "ein-neues-passwort"}).text
    assert "Passwort gespeichert" in done_inv
    assert "ungültig oder abgelaufen" in pub.get(f"/invite/{token1}").text, "Link funktioniert nur einmal"
    n1, n1t, n1home = login("neu1", "ein-neues-passwort")
    assert "FF Musterstadt" in n1home and "Andere Wehr" not in n1home and ">Einstellungen<" not in n1home
    assert "Einladung offen" not in c.get("/users").text

    # erneut senden macht den alten Link ungültig; abgelaufene Links gelten nicht
    assert "Link an neu1@wehr.example senden" in c.get(f"/users/{neu1_id}/edit").text
    c.post(f"/users/{neu1_id}/invite", data={"csrf": tok}); token2 = re.search(r"/invite/([\w-]+)", outbox[-1][2]).group(1)
    r = c.post(f"/users/{neu1_id}/invite", data={"csrf": tok}); token3 = re.search(r"/invite/([\w-]+)", outbox[-1][2]).group(1)
    assert "Link zum Festlegen des Passworts an neu1@wehr.example geschickt" in r.text and token2 != token3
    assert "ungültig oder abgelaufen" in pub.get(f"/invite/{token2}").text and "Hallo" in pub.get(f"/invite/{token3}").text
    assert "FF Musterstadt" in login("neu1", "ein-neues-passwort")[2], "altes Passwort bleibt gültig, bis ein neues gesetzt ist"
    with m.SessionLocal() as db:
        db.get(m.User, neu1_id).invite_expires = m.utcnow() - dt.timedelta(minutes=1); db.commit()
    assert "ungültig oder abgelaufen" in pub.get(f"/invite/{token3}").text
    assert n1.post(f"/users/{neu1_id}/invite", data={"csrf": n1t}).status_code == 403

    # Versand scheitert: Benutzer bleibt angelegt, Meldung nennt den Grund
    mailer.deliver = lambda *a: (_ for _ in ()).throw(RuntimeError("Der Mailserver hat die Empfängeradresse abgelehnt."))
    r = c.post("/users/save", data=dict(NEWU, username="neu2", email="neu2@wehr.example", send_invite="on"))
    assert "gespeichert, aber die Einladung ging nicht raus" in r.text and "Empfängeradresse abgelehnt" in r.text
    with m.SessionLocal() as db:
        assert db.query(m.User).filter_by(username="neu2").count() == 1
    mailer.deliver = real_deliver
    # ohne Einladung weiterhin mit festem Passwort
    c.post("/users/save", data=dict(NEWU, username="neu3", password="festes-passwort-1", email="neu3@wehr.example"))
    assert "FF Musterstadt" in login("neu3", "festes-passwort-1")[2] and len(outbox) == 3

    # ---------- Termine aus CSV ----------
    from app import events
    assert events.split_datetime("24.12.2026 19:00") == (dt.date(2026, 12, 24), dt.time(19, 0), "")
    assert events.split_datetime("2027-01-14T07:30:00")[:2] == (dt.date(2027, 1, 14), dt.time(7, 30))
    assert events.split_datetime("19 Uhr")[:2] == (None, dt.time(19, 0)) and events.split_datetime("19.30")[:2] == (None, dt.time(19, 30))
    assert events.split_datetime("5.2.27")[0] == dt.date(2027, 2, 5) and events.split_datetime("morgen")[2] and events.split_datetime("25:00")[2]
    CSV = ("Titel;Datum;Beginn;Ende;Ort;Beschreibung;Gruppen;ID\r\n"
           "Übungsdienst Atemschutz;14.01.2027;19:00;21:30;Gerätehaus;Belastungsübung;;2027-001\r\n"
           "Jahreshauptversammlung;05.02.2027;20:00;;DGH;;Löschzug 1, Führung;2027-002\r\n"
           "Zeltlager;17.07.2027;;;Zeltplatz;;;2027-003\r\n"
           "Nachtübung;20.03.2027;22:00;01:00;;;;\r\n"
           ";01.04.2027;18:00;;;;;\r\n"
           "Kaputtes Datum;irgendwann;18:00;;;;;\r\n"
           "Falsche Gruppe;02.04.2027;18:00;19:00;;;Gibtsnicht;\r\n"
           "\r\n")
    look = {"löschzug 1": 12, "führung": 13}
    parsed_csv = events.parse_csv(CSV.encode("cp1252"), look)     # Excel-Kodierung
    rws = parsed_csv["rows"]
    assert not parsed_csv["error"] and len(rws) == 7 and events.parse_csv(CSV.encode("utf-8-sig"), look)["rows"] == rws
    assert all(r["reminder_ts"] is None and r["response"] == "" for r in rws), "ohne die neuen Spalten bleibt alles leer"
    berlin = events.TZ
    assert rws[0]["ts_start"] == int(dt.datetime(2027, 1, 14, 19, 0, tzinfo=berlin).timestamp()) and rws[0]["when"] == "14.01.2027 19:00 bis 21:30"
    assert rws[0]["key"] == "2027-001" and rws[0]["address"] == "Gerätehaus" and not rws[0]["errors"] and not rws[0]["fullday"]
    assert rws[1]["group_ids"] == [12, 13] and rws[1]["ts_end"] - rws[1]["ts_start"] == 7200 and "2 Stunden angenommen" in rws[1]["notes"][0]
    assert rws[2]["fullday"] and rws[2]["when"] == "17.07.2027, ganztägig" and rws[2]["ts_end"] - rws[2]["ts_start"] == 23 * 3600 + 59 * 60
    assert rws[3]["ts_end"] - rws[3]["ts_start"] == 3 * 3600 and rws[3]["key"].startswith("gw-") and "Folgetag" in rws[3]["notes"][0]
    assert rws[4]["errors"] == ["Titel fehlt"] and "kein erkennbares Datum" in rws[5]["errors"][0] and "Gibtsnicht" in rws[6]["errors"][0]
    assert events.parse_csv(b"Name,Wann\nx,y")["error"].startswith("Keine Spalte für den Titel") and events.parse_csv(b"")["error"]
    comma = events.parse_csv("Termin,Beginn,Ende\nDienst,2027-03-01 18:00,2027-03-01 20:00\n".encode())["rows"][0]
    assert comma["when"] == "01.03.2027 18:00 bis 20:00" and not comma["errors"]
    dup = events.parse_csv("Titel;Datum;ID\nA;01.03.2027;7\nB;02.03.2027;7\n".encode())["rows"]
    assert dup[1]["errors"] == ["kommt in der Datei doppelt vor"]
    ev = events.build_event(rws[0], {"audience": "all"})
    assert ev == {"Event": {"foreign_id": "2027-001", "title": "Übungsdienst Atemschutz", "ts_start": rws[0]["ts_start"], "ts_end": rws[0]["ts_end"],
                            "fullday": False, "send_push": False, "send_sms": False, "send_call": False, "send_mail": False, "send_pager": False,
                            "text": "Belastungsübung", "address": "Gerätehaus", "notification_type": 2, "response_type": 0}, "instructions": {}}, ev
    at = lambda *a: int(dt.datetime(*a, tzinfo=berlin).timestamp())
    assert events.stamp("2027-01-13T18:00") == at(2027, 1, 13, 18, 0) and events.stamp("") is None and events.stamp("quatsch") is None
    BEFORE = {"reminder_mode": "before", "reminder_days": 1, "reminder_time": "18:30", "reminder_channels": ["push", "mail"]}
    ev2 = events.build_event(rws[1], dict(BEFORE, audience="persons", ucr_ids=[501], channels=["push", "mail", "sms"]))
    assert ev2["Event"]["notification_type"] == 3 and ev2["Event"]["group"] == [12, 13] and "user_cluster_relation" not in ev2["Event"]
    assert ev2["Reminder"] == {"ts": at(2027, 2, 4, 18, 30), "send_push": True, "send_mail": True}, ev2["Reminder"]
    assert (ev2["Event"]["send_push"], ev2["Event"]["send_sms"], ev2["Event"]["send_mail"], ev2["Event"]["send_call"], ev2["Event"]["send_pager"]) == (True, True, True, False, False)
    same_day = events.build_event(rws[0], dict(BEFORE, reminder_days=0, reminder_time="12:00", reminder_channels=["mail"]))
    assert same_day["Reminder"] == {"ts": at(2027, 1, 14, 12, 0), "send_push": False, "send_mail": True}
    assert "Reminder" not in events.build_event(rws[0], dict(BEFORE, reminder_days=0, reminder_time="19:00")), "Erinnerung nie zum oder nach dem Beginn"
    fixed = {"reminder_mode": "fixed", "reminder_ts": at(2027, 1, 20, 9, 0), "reminder_channels": ["push"]}
    assert "Reminder" not in events.build_event(rws[0], fixed) and events.build_event(rws[1], fixed)["Reminder"]["ts"] == at(2027, 1, 20, 9, 0)
    assert "läge nicht vor dem Termin" in events.summary(rws[0], fixed, events.build_event(rws[0], fixed))["reminder"]
    yes = events.build_event(rws[0], {"response": "yesno", "response_until": at(2027, 1, 10, 12, 0)})["Event"]
    assert yes["response_type"] == 1 and "custom_answers" not in yes and yes["response_until"] is True and yes["ts_response"] == at(2027, 1, 10, 12, 0)
    free = events.build_event(rws[0], {"response": "text", "response_until": at(2027, 2, 1, 12, 0)})["Event"]
    assert free["response_type"] == 1 and free["custom_answers"] is True and "ts_response" not in free, "Frist nach dem Termin wird weggelassen"
    CSV2 = ("Titel;Datum;Beginn;Erinnerung;Rückmeldung\nA;14.01.2027;19:00;13.01.2027 17:15;freitext\nB;14.01.2027;19:00;12.01.2027;nein\n"
            "C;14.01.2027;19:00;15.01.2027 10:00;ja\nD;14.01.2027;19:00;18:00;vielleicht\n")
    own = events.parse_csv(CSV2.encode())["rows"]
    assert own[0]["reminder_ts"] == at(2027, 1, 13, 17, 15) and own[0]["response"] == "text" and own[1]["reminder_ts"] == at(2027, 1, 12, 18, 0) and own[1]["response"] == "none"
    assert own[2]["errors"] == ["Erinnerung liegt nicht vor dem Termin"] and len(own[3]["errors"]) == 2
    mixed = events.build_event(own[0], dict(BEFORE, response="none"))   # Angaben der Zeile gehen vor
    assert mixed["Reminder"]["ts"] == at(2027, 1, 13, 17, 15) and mixed["Event"]["custom_answers"] is True
    assert events.build_event(own[1], {"response": "text"})["Event"]["response_type"] == 0
    info = events.summary(own[0], {"channels": ["push", "sms"]}, events.build_event(own[0], {"channels": ["push", "sms"]}))
    assert info == {"audience": "alle", "channels": "Push-Nachricht, SMS", "reminder": "13.01.2027 17:15", "response": "ja / nein und Freitext"}, info
    ev3 = events.build_event(rws[0], {"audience": "persons", "ucr_ids": [501]})
    assert ev3["Event"]["notification_type"] == 4 and ev3["Event"]["user_cluster_relation"] == [501] and ev3["instructions"] == {"user_cluster_relation": {"mapping": "id"}}

    with m.SessionLocal() as db:   # Gruppenliste und persönlicher Schlüssel der Löschgruppe 1 für den Ablauf
        t1 = db.get(m.Tenant, 1); t1.directory = json.dumps(parsed); t1.accesskey_user_enc = __import__("app.security", fromlist=["x"]).encrypt("persoenlich456"); db.commit()
    evpage = c.get("/tenants/1/events").text
    assert "CSV-Datei hochladen" in evpage and "termine-vorlage.csv" in evpage and "Noch nichts importiert" in evpage
    vorlage = c.get("/static/termine-vorlage.csv").content
    assert not any(r["errors"] for r in events.parse_csv(vorlage)["rows"]) and len(events.parse_csv(vorlage)["rows"]) == 3
    assert "Bitte eine CSV-Datei auswählen" in c.post("/tenants/1/events/upload", data={"csrf": tok}).text
    assert "Keine Spalte für den Titel" in c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("x.csv", b"a;b\n1;2")}).text
    assert c.post("/tenants/1/events/upload", data={}, files={"file": ("x.csv", CSV.encode())}).status_code == 403
    prev = c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("dienstplan.csv", CSV.encode("cp1252"))})
    assert "/events/batch/1" in str(prev.url) and "Vorschau: dienstplan.csv" in prev.text
    assert "4 Termine in DIVERA anlegen" in prev.text and "Titel fehlt" in prev.text and "Löschzug 1, Führung" in prev.text and "Muster, Max" in prev.text
    posted = []
    def fake_send(key, payload):
        posted.append((key, payload))
        return (False, "HTTP 500: kaputt") if payload["Event"]["title"] == "Zeltlager" else (True, 'HTTP 200: {"success":true}')
    real_event_send, events.send_event = events.send_event, fake_send
    assert "mindestens eine Person ankreuzen" in c.post("/events/batch/1/import", data={"csrf": tok, "audience": "persons"}).text and not posted
    assert "Datum und Uhrzeit wählen" in c.post("/events/batch/1/import", data={"csrf": tok, "reminder_mode": "fixed", "reminder_channel": ["push"]}).text
    assert "wie erinnert werden soll" in c.post("/events/batch/1/import", data={"csrf": tok, "reminder_mode": "before"}).text and not posted
    assert 'type="datetime-local" name="reminder_at"' in prev.text and 'name="channel" value="sms"' in prev.text and 'name="response" value="text"' in prev.text
    res = c.post("/events/batch/1/import", data={"csrf": tok, "audience": "persons", "ucr": ["501"], "reminder_mode": "before", "reminder_days": "1",
                                                 "reminder_time": "18:00", "reminder_channel": ["push", "mail"], "channel": ["mail", "boese"],
                                                 "response": "text", "response_until": "2027-01-10T12:00"})
    assert "ja / nein und Freitext, bis 10.01.2027 12:00" in res.text and "13.01.2027 18:00" in res.text and ">E-Mail<" in res.text
    assert "3 Termine in DIVERA angelegt" in res.text and "1 fehlgeschlagen" in res.text and "HTTP 500: kaputt" in res.text
    assert [p[0] for p in posted] == ["persoenlich456"] * 4 and len(posted) == 4, "nur die fehlerfreien Zeilen, mit dem persönlichen Schlüssel"
    assert posted[0][1]["Event"]["user_cluster_relation"] == [501] and posted[1][1]["Event"]["group"] == [12, 13] and posted[0][1]["Event"]["send_push"] is False
    assert posted[0][1]["Reminder"] == {"ts": at(2027, 1, 13, 18, 0), "send_push": True, "send_mail": True}
    assert posted[0][1]["Event"]["send_mail"] is True and posted[0][1]["Event"]["send_sms"] is False and posted[0][1]["Event"]["custom_answers"] is True
    assert posted[0][1]["Event"]["ts_response"] == at(2027, 1, 10, 12, 0)
    with m.SessionLocal() as db:
        assert {e.key for e in db.query(m.ImportedEvent)} == {"2027-001", "2027-002", rws[3]["key"]} and db.query(m.ImportBatch).count() == 1
    again_prev = c.get("/events/batch/1").text
    assert "1 Termin in DIVERA anlegen" in again_prev and again_prev.count("schon importiert</span>") == 3
    posted.clear()
    events.send_event = lambda key, payload: posted.append(payload) or (True, "HTTP 200: ok")
    assert "1 Termin in DIVERA angelegt" in c.post("/events/batch/1/import", data={"csrf": tok}).text and len(posted) == 1
    assert posted[0]["Event"]["title"] == "Zeltlager" and posted[0]["Event"]["notification_type"] == 2 and "Reminder" not in posted[0]
    assert posted[0]["Event"]["response_type"] == 0 and posted[0]["Event"]["send_push"] is False
    with m.SessionLocal() as db:
        assert db.query(m.ImportBatch).count() == 0 and db.query(m.ImportedEvent).count() == 4, "erledigte Datei wird gelöscht"
    assert c.get("/events/batch/1").status_code == 404
    # Zeilen in der Vorschau bearbeiten (Batch 1 ist schon abgearbeitet; neue Datei)
    EDIT = ("Titel;Datum;Beginn;Ende;Ort;Gruppen;Erinnerung;Rückmeldung;ID\r\n"
            "Kaputter Termin;irgendwann;19:00;;Gerätehaus;Gibtsnicht;;vielleicht;ed-1\r\n"
            "Nachtübung;20.03.2027;22:00;01:00;;;;;ed-2\r\n"
            "Doppelt;21.03.2027;19:00;20:00;;;;;ed-3\r\n")
    prev_ed = c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("edit.csv", EDIT.encode())})
    bid_ed = int(str(prev_ed.url).rstrip("/").rsplit("/", 1)[1])
    assert "Korrigieren</a>" in prev_ed.text and prev_ed.text.count("Bearbeiten</a>") == 2 and "2 Termine in DIVERA anlegen" in prev_ed.text
    form_ed = c.get(f"/events/batch/{bid_ed}/row/2").text
    assert "Noch fehlerhaft" in form_ed and "<code>irgendwann</code>" in form_ed and 'name="start" value="19:00"' in form_ed
    assert "Gibtsnicht" in form_ed and "<code>vielleicht</code>" in form_ed and 'value="ed-1"' in form_ed and 'value="Gerätehaus"' in form_ed
    night = c.get(f"/events/batch/{bid_ed}/row/3").text
    assert 'name="date" value="2027-03-20"' in night and 'name="end" value="01:00"' in night and 'name="enddate" value=""' in night
    fixed = c.post(f"/events/batch/{bid_ed}/row/2", data={"csrf": tok, "title": "Korrigierter Termin", "date": "2027-03-14", "start": "19:00", "end": "21:00",
                                                         "address": "Gerätehaus", "grp": ["12"], "reminder": "2027-03-13T18:00", "response": "yesno", "id": "ed-1"})
    assert "Zeile 2 „Korrigierter Termin“ geändert" in fixed.text and "3 Termine in DIVERA anlegen" in fixed.text and "bearbeitet" in fixed.text
    with m.SessionLocal() as db:
        r2 = json.loads(db.get(m.ImportBatch, bid_ed).rows)[0]
        assert r2["group_ids"] == [12] and r2["ts_start"] == at(2027, 3, 14, 19, 0) and r2["reminder_ts"] == at(2027, 3, 13, 18, 0) and r2["response"] == "yesno"
    dup = c.post(f"/events/batch/{bid_ed}/row/4", data={"csrf": tok, "title": "Doppelt", "date": "2027-03-21", "start": "19:00", "id": "ed-2"}).text
    assert "noch fehlerhaft: ID kommt in der Datei schon in einer anderen Zeile vor" in dup and "2 Termine in DIVERA anlegen" in dup
    bad = c.post(f"/events/batch/{bid_ed}/row/4", data={"csrf": tok, "title": "Doppelt", "date": "2027-03-21", "start": "19:00", "reminder": "2027-03-22T18:00", "id": "ed-3"}).text
    assert "Erinnerung liegt nicht vor dem Termin" in bad
    gone = c.post(f"/events/batch/{bid_ed}/row/4", data={"csrf": tok, "remove": "1"}).text
    assert "Zeile 4 „Doppelt“ entfernt" in gone and "2 Termine in DIVERA anlegen" in gone and 'id="zeile-4"' not in gone
    assert c.get(f"/events/batch/{bid_ed}/row/4").status_code == 404 and c.get(f"/events/batch/{bid_ed}/row/99").status_code == 404
    assert e.get(f"/events/batch/{bid_ed}/row/2").status_code in (200, 404) and n1.get(f"/events/batch/{bid_ed}/row/2").status_code == 403
    posted.clear()
    done_ed = c.post(f"/events/batch/{bid_ed}/import", data={"csrf": tok}).text
    assert "2 Termine in DIVERA angelegt" in done_ed and posted[0]["Event"]["title"] == "Korrigierter Termin" and posted[0]["Event"]["group"] == [12]
    assert posted[0]["Event"]["response_type"] == 1 and posted[0]["Reminder"]["ts"] == at(2027, 3, 13, 18, 0)
    # Datei legt alles selbst fest: in der Maske ist nichts auszuwählen, Absenden ohne Eingaben genügt
    assert "Ohne Eingabe gilt: alle Mitglieder der Einheit, keine Benachrichtigung beim Anlegen, keine Erinnerung, keine Rückmeldung" in prev.text
    assert "Hier ist nichts auszuwählen" not in prev.text
    FULL = ("Titel;Datum;Beginn;Ende;Gruppen;Erinnerung;Rückmeldung;ID\r\n"
            "Maschinistenausbildung;10.03.2027;19:00;21:00;Löschzug 1;09.03.2027 18:00;ja;full-1\r\n"
            "Führungsbesprechung;11.03.2027;20:00;21:00;Führung;10.03.2027;freitext;full-2\r\n")
    prev_full = c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("voll.csv", FULL.encode())})
    assert "Hier ist nichts auszuwählen" in prev_full.text and 'name="audience" value="groups"' not in prev_full.text
    assert "Wählbar ist hier nur, wie erinnert wird" in prev_full.text and 'name="reminder_mode" value="before"' not in prev_full.text
    assert "Wählbar ist hier nur eine Frist" in prev_full.text and 'name="response" value="yesno"' not in prev_full.text
    assert "Ohne Eingabe gilt: die Gruppen aus der Datei, keine Benachrichtigung beim Anlegen, Erinnerung wie in der Datei, Rückmeldung wie in der Datei" in prev_full.text
    posted.clear()
    done_full = c.post(str(prev_full.url).replace("http://testserver", "") + "/import", data={"csrf": tok}).text
    assert "2 Termine in DIVERA angelegt" in done_full and [p_["Event"]["group"] for p_ in posted] == [[12], [13]]
    assert posted[0]["Reminder"]["ts"] == at(2027, 3, 9, 18, 0) and posted[0]["Reminder"]["send_push"] is True
    assert posted[0]["Event"]["response_type"] == 1 and posted[1]["Event"].get("custom_answers") is True
    half = c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("halb.csv", (FULL.replace("full-", "half-") + "Ohne Gruppe;12.03.2027;19:00;20:00;;;;half-3\r\n").encode())})
    assert "Hier ist nichts auszuwählen" not in half.text and "Die Auswahl hier gilt für alle übrigen Zeilen" in half.text
    with m.SessionLocal() as db:
        db.query(m.ImportBatch).delete(); db.commit()
    # dieselbe Datei noch einmal: nichts Neues
    prev2 = c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("dienstplan.csv", CSV.encode())})
    assert "0 Termine in DIVERA anlegen" in prev2.text
    assert "kein neuer Termin" in c.post(str(prev2.url).replace("http://testserver", "") + "/import", data={"csrf": tok}).text
    assert "Übungsdienst Atemschutz" in c.get("/tenants/1/events").text and "Terminimport" in c.get("/logs").text
    # DIVERA lehnt den Schlüssel ab: sofort abbrechen statt alle Zeilen durchzuprobieren
    posted.clear()
    events.send_event = lambda key, payload: posted.append(1) or (False, 'HTTP 403: {"message":"Nicht autorisiert"}')
    r403 = c.post("/tenants/1/events/upload", data={"csrf": tok}, files={"file": ("neu.csv", "Titel;Datum\nA;01.05.2027\nB;02.05.2027\nC;03.05.2027\n".encode())})
    stop = c.post(str(r403.url).replace("http://testserver", "") + "/import", data={"csrf": tok})
    assert len(posted) == 1 and "2 nicht mehr versucht" in stop.text and "trotzdem abgelehnt" in stop.text
    events.send_event = real_event_send
    # Rechte: ohne Senderecht kein Import, fremde Löschgruppe unsichtbar
    assert n1.get("/tenants/1/events").status_code == 403 and 'href="/events?tenant=1"' not in n1.get("/tenants/1").text
    assert e.get("/tenants/1/events").status_code == 200 and e.get("/tenants/2/events").status_code == 404
    c.post("/tenants/2/events/upload", data={"csrf": tok}, files={"file": ("fremd.csv", "Titel;Datum\nFremd;01.06.2027\n".encode())})
    with m.SessionLocal() as db:
        foreign_batch = db.query(m.ImportBatch).filter_by(tenant_id=2).one().id
    assert e.get(f"/events/batch/{foreign_batch}").status_code == 404 and e.post(f"/events/batch/{foreign_batch}/import", data={"csrf": et}).status_code == 404

    # ---------- Startseite nach Rechten ----------
    start = c.get("/").text
    for label in ("Alarm senden", "Mitteilung senden", "Termine anlegen", "Sicherung", "Deine Löschgruppen", "Letzte Meldungen an DIVERA", "Angemeldet"):
        assert label in start, label
    assert 'href="/tenants">Löschgruppen</a>' in start and '<a href="/">Start</a>' in start and "Löschgruppe anlegen" not in start
    assert "Löschgruppe anlegen" in c.get("/tenants").text and "Angemeldet" not in c.get("/tenants").text
    estart, nstart = e.get("/").text, n1.get("/").text
    assert "Alarm senden" in estart and "Deine Löschgruppe<" in estart and "Andere Wehr" not in estart and 'href="/backup"' not in estart
    assert "Alarm senden" not in nstart and "Jetzt abrufen" not in nstart and "Mein Konto" in nstart and "Angemeldet" not in nstart

    # ---------- Benachrichtigungen per E-Mail ----------
    from app import notify, syslog
    notify.INTERVAL = 10 ** 9   # der Hintergrunddienst soll dem Test keine Ereignisse wegnehmen
    acc = e.get("/account").text
    assert "Benachrichtigungen per E-Mail" in acc and 'value="transfer"' in acc and 'value="source"' in acc and 'value="system"' not in acc
    assert 'value="system"' in c.get("/account").text
    assert "bitte eine E-Mail-Adresse" in e.post("/account/notify", data={"csrf": et, "email": "", "notify": ["transfer"]}).text
    assert "ungültig" in e.post("/account/notify", data={"csrf": et, "email": "kein-at", "notify": ["transfer"]}).text
    assert "gespeichert" in e.post("/account/notify", data={"csrf": et, "email": "bearb@wehr.example", "notify": ["transfer", "source", "system", "quatsch"]}).text
    c.post("/account/notify", data={"csrf": tok, "email": "chef@wehr.example", "notify": ["transfer", "source", "system"]})
    with m.SessionLocal() as db:
        bearb = db.query(m.User).filter_by(username="bearb").one()
        assert json.loads(bearb.notify) == ["transfer", "source"] and bearb.email == "bearb@wehr.example", "Systemfehler nur für Administratoren"
    posted, keep_deliver = [], mailer.deliver
    mailer.deliver = lambda settings, to, subject, text_: posted.append((to, subject, text_))
    try:
        probe = e.post("/account/notify", data={"csrf": et, "email": "bearb@wehr.example", "notify": ["transfer", "source"], "send_test": "1"}).text
        assert "Probenachricht an bearb@wehr.example verschickt" in probe and posted.pop()[1] == "DIVERA Gateway: Probenachricht"
        notify.run(); posted.clear()   # Stand setzen: Altes wird nicht nachgemeldet
        assert notify.run() == 0 and not posted
        with m.SessionLocal() as db:
            t1, t2 = db.get(m.Tenant, 1), db.get(m.Tenant, 2)
            db.add(m.Log(tenant_id=1, tenant_name=t1.name, subject="Sperrung Hauptstr.", status="fehler", detail="HTTP 403: abgelehnt"))
            db.add(m.Log(tenant_id=2, tenant_name=t2.name, subject="FREMDER-FEHLER", status="fehler", detail="HTTP 500"))
            db.add(m.Log(tenant_id=1, tenant_name=t1.name, subject="Alles gut", status="gesendet", detail="HTTP 200"))
            syslog.note(db, "fehler", "Quelle", "Abruf von „Probepostfach“ fehlgeschlagen", "ReadTimeout", tenant=t1)
            syslog.note(db, "info", "Quelle", "Verbindung zu „Probepostfach“ funktioniert wieder", tenant=t1)
            syslog.note(db, "fehler", "Sicherung", "Automatische Sicherung fehlgeschlagen", "Platte voll")
            syslog.note(db, "fehler", "E-Mail-Versand", "Einladung konnte nicht verschickt werden", "SMTP")
            syslog.note(db, "info", "Anmeldung", "jemand hat sich angemeldet")
            db.commit()
        assert notify.run() == 2 and len(posted) == 2, posted
        mails = {to: (subject, text_) for to, subject, text_ in posted}
        subj_e, body_e = mails["bearb@wehr.example"]
        assert subj_e == "DIVERA Gateway: 3 Meldungen" and "Sperrung Hauptstr." in body_e and "HTTP 403" in body_e and "fehlgeschlagen" in body_e
        assert "funktioniert wieder" in body_e and "FREMDER-FEHLER" not in body_e and "Sicherung" not in body_e and "Alles gut" not in body_e
        subj_c, body_c = mails["chef@wehr.example"]
        assert subj_c == "DIVERA Gateway: 5 Meldungen" and "FREMDER-FEHLER" in body_c and "Platte voll" in body_c and "/logs" in body_c
        assert "Einladung konnte nicht" not in body_c and "angemeldet" not in body_c.replace("Mein Konto", "")
        posted.clear()
        assert notify.run() == 0 and not posted, "jedes Ereignis wird nur einmal gemeldet"
        # Versand scheitert: einmal im Systemprotokoll vermerken, aber nicht wieder per Mail melden
        def broken(*args):
            raise RuntimeError("Mailserver nicht erreichbar")
        mailer.deliver = broken
        with m.SessionLocal() as db:
            db.add(m.Log(tenant_id=1, tenant_name="FF Musterstadt", subject="Noch ein Fehler", status="fehler", detail="x")); db.commit()
        assert notify.run() == 0 and "Benachrichtigung per E-Mail konnte nicht verschickt werden" in c.get("/logs?view=system").text
        mailer.deliver = lambda settings, to, subject, text_: posted.append((to, subject, text_))
        assert notify.run() == 0 and not posted
        c.post("/account/notify", data={"csrf": tok, "email": "chef@wehr.example"})   # alles abwählen
        with m.SessionLocal() as db:
            db.add(m.Log(tenant_id=2, tenant_name="Andere Wehr", subject="Fehler ohne Empfänger", status="fehler", detail="x")); db.commit()
        assert notify.run() == 0 and not posted
    finally:
        mailer.deliver = keep_deliver

    # ---------- Als App: Manifest, Service Worker, Push-Meldungen ----------
    import base64, struct
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from app import push
    static = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static")
    anon = TestClient(app, base_url="http://testserver")
    man = anon.get("/manifest.webmanifest")
    assert man.status_code == 200 and man.headers["content-type"].startswith("application/manifest+json")
    assert man.json()["display"] == "standalone" and man.json()["start_url"] == "/" and len(man.json()["icons"]) == 3
    for icon in man.json()["icons"] + [{"src": "/static/icons/apple-touch-icon.png"}, {"src": "/static/icons/badge-96.png"}]:
        assert open(os.path.join(static, icon["src"].replace("/static/", "")), "rb").read(8) == b"\x89PNG\r\n\x1a\n", icon
    assert any(i["purpose"] == "maskable" for i in man.json()["icons"])
    worker_js = anon.get("/sw.js")
    assert worker_js.status_code == 200 and "javascript" in worker_js.headers["content-type"] and worker_js.headers["cache-control"] == "no-cache"
    assert f'VERSION = "{VERSION}"' in worker_js.text and "__VERSION__" not in worker_js.text
    off = anon.get("/offline")
    assert off.status_code == 200 and "nicht erreichbar" in off.text and "http://" not in off.text.replace("http://testserver", "")
    loginpage = anon.get("/login").text
    assert 'rel="manifest" href="/manifest.webmanifest"' in loginpage and "/static/pwa.js" in loginpage and "apple-touch-icon" in loginpage
    assert "<script>" not in loginpage, "Skripte nur aus Dateien, sonst sperrt sie die Content-Security-Policy"
    # Logo und Seitenfuß mit Flammen und Atemschutzträger
    assert 'class="loginbrand"><img src="/static/icons/icon-192.png"' in loginpage and '<footer class="fuss">' in loginpage and "fuss-figur" in loginpage
    for bild, kopf in (("img/feuer.webp", b"RIFF"), ("img/atemschutz.svg", b"<svg"), ("icons/logo-96.png", b"\x89PNG")):
        assert open(os.path.join(static, bild), "rb").read(4) == kopf and anon.get(f"/static/{bild}").status_code == 200, bild
    assert "url(/static/img/feuer.webp)" in anon.get("/static/style.css").text and "/static/icons/logo-96.png" in c.get("/").text
    assert "footer.fuss { position:fixed;" in anon.get("/static/style.css").text and 'class="fz-von"' in loginpage, "Fußzeile steht fest am Fensterrand"
    acc = e.get("/account").text
    public = re.search(r'id="push-card" data-key="([\w-]+)"', acc).group(1)
    assert len(push.unb64(public)) == 65 and public == re.search(r'data-key="([\w-]+)"', c.get("/account").text).group(1), "ein Schlüssel für alle"
    assert "Als App auf dem Handy" in acc and "Deine Geräte mit Push-Meldungen" not in acc

    def raw(key):
        return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def opened(body, key, secret):
        """Entschlüsselt wie der Browser (RFC 8291), unabhängig von push.encrypt geschrieben."""
        salt, (size, idlen) = body[:16], struct.unpack("!IB", body[16:21])
        sender, sealed = body[21:21 + idlen], body[21 + idlen:]
        shared = key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), sender))
        ikm = HKDF(hashes.SHA256(), 32, secret, b"WebPush: info\x00" + raw(key) + sender).derive(shared)
        cek = HKDF(hashes.SHA256(), 16, salt, b"Content-Encoding: aes128gcm\x00").derive(ikm)
        nonce = HKDF(hashes.SHA256(), 12, salt, b"Content-Encoding: nonce\x00").derive(ikm)
        plain = AESGCM(cek).decrypt(nonce, sealed, None)
        assert size == 4096 and plain.endswith(b"\x02")
        return json.loads(plain[:-1])

    phone, phone_secret = ec.generate_private_key(ec.SECP256R1()), os.urandom(16)
    ENDPOINT = "https://fcm.googleapis.com/fcm/send/geheime-adresse-123"
    SUB = {"csrf": et, "endpoint": ENDPOINT, "p256dh": push.b64(raw(phone)), "auth": push.b64(phone_secret)}
    assert e.post("/push/subscribe", data=dict(SUB, csrf="falsch")).status_code == 403
    assert anon.post("/push/subscribe", data=SUB, follow_redirects=False).status_code == 303
    for bad in ("http://fcm.googleapis.com/x", "https://intern.example/x", "https://fcm.googleapis.com.boese.example/x", "https://127.0.0.1/x"):
        assert e.post("/push/subscribe", data=dict(SUB, endpoint=bad)).status_code == 400, bad
    assert e.post("/push/subscribe", data=dict(SUB, auth="kurz")).status_code == 400
    ua = {"user-agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36"}
    assert e.post("/push/subscribe", data=SUB, headers=ua).json() == {"ok": True}
    assert e.post("/push/subscribe", data=SUB, headers=ua).json() == {"ok": True}, "dasselbe Gerät noch einmal: kein zweiter Eintrag"
    with m.SessionLocal() as db:
        dev = db.query(m.PushDevice).one()
        bearb_id = db.query(m.User).filter_by(username="bearb").one().id
        assert dev.user_id == bearb_id and dev.label == "Android, Chrome" and "geheime-adresse" not in dev.endpoint_enc
    acc = e.get("/account").text
    assert "Deine Geräte mit Push-Meldungen" in acc and "Android, Chrome" in acc and "geheime-adresse" not in acc
    assert "Deine Geräte mit Push-Meldungen" not in c.get("/account").text, "fremde Geräte sieht niemand"
    assert c.post(f"/push/devices/{dev.id}/delete", data={"csrf": tok}).status_code == 404, "fremdes Gerät lässt sich nicht entfernen"
    assert c.post("/push/test", data=dict(SUB, csrf=tok)).status_code == 404

    pushed, keep_post, answer = [], push.post, [201]
    def fake_post(endpoint, headers, body):
        pushed.append((endpoint, headers, body))
        return answer[0]
    push.post = fake_post
    try:
        assert e.post("/push/test", data=SUB).json() == {"ok": True}
        p_endpoint, p_headers, p_body = pushed.pop()
        assert p_endpoint == ENDPOINT and p_headers["Content-Encoding"] == "aes128gcm" and int(p_headers["TTL"]) > 0
        p_probe = opened(p_body, phone, phone_secret)
        assert p_probe["title"] == "DIVERA Gateway: Probemeldung" and p_probe["url"] == "/account"
        # Ausweis gegenüber dem Push-Dienst: mit dem Schlüssel des Gateways signiert, für genau diesen Dienst ausgestellt
        token, shown = re.fullmatch(r"vapid t=([\w.-]+), k=([\w-]+)", p_headers["Authorization"]).groups()
        assert shown == public
        head, claims, sig = token.split(".")
        sig = push.unb64(sig)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), push.unb64(shown)).verify(
            encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
        claims = json.loads(push.unb64(claims))
        assert claims["aud"] == "https://fcm.googleapis.com" and claims["sub"].startswith(("mailto:", "https://")) and claims["exp"] > dt.datetime.now().timestamp()

        # Ereignisse kommen als Push an, auch ohne E-Mail-Adresse und ohne eingerichteten E-Mail-Versand
        assert "gespeichert" in e.post("/account/notify", data={"csrf": et, "email": "", "notify": ["transfer", "source"]}).text, "mit Push geht es ohne Adresse"
        notify.run(); pushed.clear()
        with m.SessionLocal() as db:
            t1 = db.get(m.Tenant, 1)
            db.add(m.Log(tenant_id=1, tenant_name=t1.name, subject="Sperrung B9", status="fehler", detail="HTTP 403: abgelehnt"))
            db.add(m.Log(tenant_id=2, tenant_name="Andere Wehr", subject="FREMDER-FEHLER", status="fehler", detail="HTTP 500"))
            db.commit()
        assert notify.run() == 0 and len(pushed) == 1, "keine E-Mail, eine Push-Meldung"
        one = opened(pushed.pop()[2], phone, phone_secret)
        assert one["title"] == "DIVERA Gateway" and "Übergabe an DIVERA fehlgeschlagen" in one["body"] and "Sperrung B9" in one["body"]
        assert "FREMDER" not in one["body"] and one["url"] == "/logs"
        with m.SessionLocal() as db:
            t1 = db.get(m.Tenant, 1)
            for n in range(5):
                db.add(m.Log(tenant_id=1, tenant_name=t1.name, subject=f"Fehler {n}", status="fehler", detail="x"))
            db.commit()
        notify.run()
        many = opened(pushed.pop()[2], phone, phone_secret)
        assert many["title"] == "DIVERA Gateway: 5 Meldungen" and "und 2 weitere" in many["body"] and len(json.dumps(many)) < 1500
        with m.SessionLocal() as db:
            assert db.query(m.PushDevice).one().last_ok is not None
        # Der Push-Dienst lehnt ab: einmal im Systemprotokoll, das Gerät bleibt
        answer[0] = 500
        with m.SessionLocal() as db:
            db.add(m.Log(tenant_id=1, tenant_name="FF Musterstadt", subject="Noch einer", status="fehler", detail="x")); db.commit()
        notify.run()
        syspage = c.get("/logs?view=system").text
        assert "Push-Meldung konnte nicht zugestellt werden" in syspage and "geheime-adresse" not in syspage
        with m.SessionLocal() as db:
            assert db.query(m.PushDevice).count() == 1
        # Das Gerät hat sich abgemeldet (410): der Eintrag verschwindet von selbst
        answer[0] = 410
        with m.SessionLocal() as db:
            db.add(m.Log(tenant_id=1, tenant_name="FF Musterstadt", subject="Letzter", status="fehler", detail="x")); db.commit()
        notify.run()
        with m.SessionLocal() as db:
            assert db.query(m.PushDevice).count() == 0
        assert "bitte eine E-Mail-Adresse" in e.post("/account/notify", data={"csrf": et, "email": "", "notify": ["transfer"]}).text, "ohne Gerät wieder Pflicht"
        # Ausschalten und Entfernen
        answer[0] = 201
        e.post("/push/subscribe", data=SUB, headers=ua)
        assert e.post("/push/unsubscribe", data=SUB).json() == {"ok": True}
        e.post("/push/subscribe", data=SUB, headers=ua)
        with m.SessionLocal() as db:
            did = db.query(m.PushDevice).one().id
        assert "Gerät entfernt" in e.post(f"/push/devices/{did}/delete", data={"csrf": et}).text
        with m.SessionLocal() as db:
            assert db.query(m.PushDevice).count() == 0
        e.post("/account/notify", data={"csrf": et, "email": "bearb@wehr.example", "notify": ["transfer", "source"]})
    finally:
        push.post = keep_post

    # ---------- Sicherung ----------
    import io, zipfile, sqlite3
    from app import backup
    auto_made = [i["name"] for i in backup.listing()]
    assert all(n.endswith("-auto.zip") for n in auto_made), "beim Start legt der Hintergrunddienst höchstens eine automatische Sicherung an"
    for n in auto_made:
        os.remove(backup.path_of(n))
    bpage = c.get("/backup").text
    assert "Noch keine Sicherung abgelegt" in bpage and 'href="/backup"' in c.get("/settings").text
    dl = c.post("/backup/download", data={"csrf": tok})
    assert dl.status_code == 200 and dl.headers["content-type"] == "application/zip" and "attachment" in dl.headers["content-disposition"]
    arch = zipfile.ZipFile(io.BytesIO(dl.content))
    assert sorted(arch.namelist()) == ["LIESMICH.txt", "gateway.db"] and "NICHT in dieser Sicherung" in arch.read("LIESMICH.txt").decode()
    snap = os.path.join(os.environ["DATA_DIR"], "probe.db")
    open(snap, "wb").write(arch.read("gateway.db"))
    con = sqlite3.connect(snap)
    assert con.execute("select count(*) from tenants").fetchone()[0] == 2 and con.execute("select count(*) from rules").fetchone()[0] >= 1
    assert "geheim123" not in str(con.execute("select accesskey_enc from tenants").fetchall()), "Accesskeys bleiben verschlüsselt"
    con.close(); os.remove(snap)
    withkey = zipfile.ZipFile(io.BytesIO(c.post("/backup/download", data={"csrf": tok, "with_key": "on"}).content))
    assert withkey.read("secret.env").decode() == "SECRET_KEY=" + "x" * 40 + "\n" and "mit SECRET_KEY" in c.get("/logs?view=system").text
    stored = c.post("/backup/store", data={"csrf": tok}).text
    assert "abgelegt" in stored and len(backup.listing()) == 1
    bname = backup.listing()[0]["name"]
    assert bname in stored and c.get(f"/backup/file/{bname}").content[:2] == b"PK"
    assert c.get("/backup/file/gateway.db").status_code == 404 and c.get("/backup/file/..%2Fgateway.db").status_code == 404
    assert backup.path_of("../gateway.db") is None and not backup.auto_due()
    old_keep, backup.KEEP = backup.KEEP, 2
    for stamp_name in ("divera-gateway-20200101-000000.zip", "divera-gateway-20200102-000000-auto.zip", "fremd.zip"):
        open(os.path.join(backup.DIR, stamp_name), "wb").write(b"PK")
    assert backup.store(auto=True).endswith("-auto.zip")
    left = sorted(os.listdir(backup.DIR))
    assert len(backup.listing()) == 2 and "fremd.zip" in left and "divera-gateway-20200101-000000.zip" not in left, left
    backup.KEEP = old_keep
    assert "gelöscht" in c.post(f"/backup/file/{bname}/delete", data={"csrf": tok}).text and backup.path_of(bname) is None
    for client, token in ((e, et), (n1, n1t)):
        assert client.get("/backup").status_code == 403 and client.post("/backup/download", data={"csrf": token}).status_code == 403
        assert client.post("/backup/store", data={"csrf": token}).status_code == 403, "Sicherung nur für Administratoren"

    # ---------- Meldung von Hand senden ----------
    home = c.get("/").text
    assert all(f'href="{path}"' in home for path in ("/alarms", "/news", "/events")) and 'href="/send"' not in home and ">Senden<" not in home
    assert "bitte wählen" in c.get("/news").text and "<h1>Mitteilungen" in c.get("/send").text, "die alte Adresse führt zu Mitteilungen"
    newsform = c.get("/news?tenant=1").text
    assert "Neue Mitteilung an FF Musterstadt" in newsform and "Muster, Max" in newsform and 'name="kind" value="news"' in newsform
    assert 'name="priority"' not in newsform and "Echter Alarm" not in newsform and "Zuletzt von Hand gesendete Mitteilungen" in newsform
    alarmform = c.get("/alarms?tenant=1").text
    assert "Neuer Alarm an FF Musterstadt" in alarmform and 'name="kind" value="alarm"' in alarmform and 'name="priority"' in alarmform
    assert "Echter Alarm" in alarmform and "Noch kein Alarm von Hand gesendet" in alarmform and 'action="/alarms"' in alarmform
    assert "Neue Mitteilung an FF Musterstadt" in e.get("/news").text, "bei nur einer Löschgruppe ist sie vorausgewählt"
    assert "Termine <span" in e.get("/events").text and "Für welche Löschgruppe" in c.get("/events").text and "Termine <span" in c.get("/events?tenant=1").text
    for path in ("/alarms", "/news", "/events", "/send"):
        assert n1.get(path).status_code == 403, path
    assert e.get("/news?tenant=2").status_code == 404 and e.get("/alarms?tenant=2").status_code == 404 and e.get("/events?tenant=2").status_code == 404
    assert ">Alarme<" not in n1.get("/").text and ">Termine<" not in n1.get("/").text
    lg = c.get("/tenants/1").text
    assert "Automatische Regeln" in lg and "Meldung senden" not in lg and "Termine aus CSV importieren" not in lg and 'href="/alarms?tenant=1"' in lg
    MAN = {"csrf": tok, "tenant_id": "1", "kind": "alarm", "notify": "default", "title": "Probe {subject}", "text": "Zeile 1\r\nZeile {x}", "address": "Gerätehaus",
           "ric": "LZ1", "priority": "on"}
    assert "Bitte ein Stichwort eintragen" in c.post("/send", data=dict(MAN, title="")).text
    hand = []
    keep_send = rules.send_divera
    rules.send_divera = lambda key, payload: hand.append((key, payload)) or (True, 'HTTP 200: {"success":true}')
    ask = c.post("/send", data=MAN).text
    assert "Wirklich an DIVERA senden?" in ask and "Achtung, echter Alarm" in ask and "Probe {subject}" in ask and 'formaction="/send"' in ask and not hand
    assert "Meldung von Hand" in ask and "Regel wird dabei nicht gespeichert" not in ask
    back = c.post("/send", data=dict(MAN, edit="1")).text
    assert 'value="Probe {subject}"' in back and 'name="kind" value="alarm"' in back and "<h1>Alarme" in back and "Zeile {x}" in back and not hand
    done = c.post("/send", data=dict(MAN, confirm="ja")).text
    assert "Alarm „Probe {subject}" in done and "an DIVERA gesendet" in done and len(hand) == 1
    assert hand[0] == ("geheim123", {"title": "Probe {subject}", "text": "Zeile 1\nZeile {x}", "address": "Gerätehaus", "ric": "LZ1", "priority": "1"}), hand[0]
    quiet = c.post("/send", data={"csrf": tok, "tenant_id": "1", "kind": "news", "notify": "custom", "title": "Info", "ucr": ["501"], "confirm": "ja"}).text
    assert "Mitteilung „Info" in quiet and hand[1][0] == "persoenlich456" and hand[1][1]["News"]["user_cluster_relation"] == [501]
    assert [hand[1][1]["News"][f"send_{n}"] for n in ("push", "sms", "call", "mail", "pager")] == [False] * 5, "nichts angekreuzt = still"
    # Benachrichtigungswege einzeln wählen, für Mitteilung und Alarm
    assert 'name="channel" value="pager"' in newsform and 'name="notify" value="custom"' in newsform
    assert "Probe {subject}" in c.get("/alarms?tenant=1").text.split("Zuletzt von Hand gesendete Alarme")[1], "gesendeter Alarm steht in der Liste"
    assert "Probe {subject}" not in c.get("/news?tenant=1").text and "<strong>Info</strong>" in c.get("/news").text
    CUSTOM = dict(MAN, notify="custom", channel=["push", "sms", "pager", "boese"], grp=["12"], ric="LZ1")
    askc = c.post("/send", data=CUSTOM).text
    assert "Push-Nachricht in der App, SMS, Pager" in askc and "nur die angekreuzten Gruppen" in askc and "RIC wird bei diesem Übertragungsweg nicht übertragen" in askc
    backc = c.post("/send", data=dict(CUSTOM, edit="1")).text
    assert 'name="channel" value="sms" checked' in backc and 'name="channel" value="mail" checked' not in backc and 'name="notify" value="custom" checked' in backc
    c.post("/send", data=dict(CUSTOM, confirm="ja"))
    key3, alarm3 = hand[2]
    assert key3 == "persoenlich456" and set(alarm3) == {"Alarm", "instructions"} and alarm3["instructions"] == {"group": {"mapping": "id"}}
    assert alarm3["Alarm"] == {"title": "Probe {subject}", "text": "Zeile 1\nZeile {x}", "notification_type": 3, "send_push": True, "send_sms": True,
                               "send_call": False, "send_mail": False, "send_pager": True, "address": "Gerätehaus", "priority": True, "group": [12]}, alarm3
    c.post("/send", data=dict(CUSTOM, kind="news", channel=["mail"], grp=[], ric="", confirm="ja"))
    assert hand[3][1]["News"]["notification_type"] == 2 and hand[3][1]["News"]["send_mail"] is True and "priority" not in hand[3][1]["News"]
    import httpx as _hx3
    seen_urls = []
    class _R3:
        status_code, text = 201, "{}"
        def json(self): return {}
    keep3, rules.httpx.post = rules.httpx.post, lambda url, params=None, data=None, json=None, timeout=None: seen_urls.append((url, json is not None)) or _R3()
    assert keep_send("k", alarm3)[0] and keep_send("k", hand[3][1])[0] and keep_send("k", {"title": "x"})[0]
    rules.httpx.post = keep3
    assert [u[0].rsplit("/", 1)[1] for u in seen_urls] == ["alarms", "news", "alarm"] and [u[1] for u in seen_urls] == [True, True, False]
    # ---------- Anhänge ----------
    from email.message import EmailMessage
    from app import uploads
    mime = EmailMessage()
    mime["From"], mime["Subject"], mime["Date"] = "amt@stadt.example", "WG: Anordnung", "Fri, 13 Nov 2026 10:00:00 +0100"
    mime.set_content("Anbei die Anordnung.")
    mime.add_alternative("<p>Anbei die Anordnung.<img src='cid:logo1'></p>", subtype="html")
    mime.get_payload()[1].add_related(b"\x89PNG-logo", maintype="image", subtype="png", cid="<logo1>", filename="logo.png")
    mime.add_attachment(b"%PDF-1.4 anordnung", maintype="application", subtype="pdf", filename="Anordnung Hasenweg.pdf")
    mime.add_attachment(b"PK-docx", maintype="application", subtype="vnd.openxmlformats-officedocument.wordprocessingml.document", filename="Plan.docx")
    mime.add_attachment(b"\xff\xd8foto", maintype="image", subtype="jpeg", filename="baustelle.jpg")
    mime.add_attachment(b"\x89PNG-sig", maintype="image", subtype="png", filename="image001.png", disposition="inline", cid="<sig1>")
    found = sources.mail_attachments(mime.as_bytes())
    assert [(f["name"], f["inline"]) for f in found] == [("Anordnung Hasenweg.pdf", False), ("Plan.docx", False), ("baustelle.jpg", False), ("image001.png", True)], found
    assert found[0]["data"] == b"%PDF-1.4 anordnung" and found[0]["type"] == "application/pdf"
    assert rules.choose_attachments("", found) == ([], [])
    assert [f["name"] for f in rules.choose_attachments("pdf", found)[0]] == ["Anordnung Hasenweg.pdf"]
    assert [f["name"] for f in rules.choose_attachments("all", found)[0]] == ["Anordnung Hasenweg.pdf", "Plan.docx", "baustelle.jpg"], "eingebettete Bilder der Signatur bleiben weg"
    big = dict(found[0], name="riesig.pdf", size=rules.ATTACH_MAX_BYTES + 1)
    many = [dict(found[0], name=f"teil{i}.pdf") for i in range(rules.ATTACH_MAX_COUNT + 1)]
    assert rules.choose_attachments("pdf", [big]) == ([], [f"riesig.pdf (zu groß, {big['size'] // 1024} kB)"])
    assert len(rules.choose_attachments("pdf", many)[0]) == rules.ATTACH_MAX_COUNT and "mehr als" in rules.choose_attachments("pdf", many)[1][0]
    # Microsoft 365: Liste ohne Inhalt, Inhalt erst bei Bedarf
    graph_calls = []
    class _G:
        def __init__(self, data): self.status_code, self._data = 200, data
        def json(self): return self._data
    def fake_graph(method, url, **kw):
        graph_calls.append(url.rsplit("/", 1)[1])
        if url.endswith("/attachments"):
            return _G({"value": [{"@odata.type": "#microsoft.graph.fileAttachment", "id": "A1", "name": "AO.pdf", "contentType": "application/pdf", "size": 9, "isInline": False},
                                 {"@odata.type": "#microsoft.graph.itemAttachment", "id": "A2", "name": "weitergeleitet", "size": 5}]})
        return _G({"contentBytes": __import__("base64").b64encode(b"%PDF-graph").decode()})
    keep_req, keep_tok = sources._request, sources._graph_token
    sources._request, sources._graph_token = fake_graph, lambda cfg: "t"
    try:
        assert sources._lazy_graph({"mailbox": "x@y.de"}, {"id": "M1", "hasAttachments": False}) == []
        gmsg = {"attachments": sources._lazy_graph({"mailbox": "x@y.de"}, {"id": "M1", "hasAttachments": True})}
        assert not graph_calls and [a["name"] for a in sources.attachments_of(gmsg)] == ["AO.pdf"] and graph_calls == ["attachments"]
        assert sources.attachments_of(gmsg) is gmsg["attachments"] and graph_calls == ["attachments"], "Liste nur einmal holen"
        assert sources.attachment_bytes(gmsg["attachments"][0]) == b"%PDF-graph" and graph_calls == ["attachments", "A1"]
    finally:
        sources._request, sources._graph_token = keep_req, keep_tok

    # Übertragungsweg: mit Anhängen immer die neuere Schnittstelle, Alarme bleiben unberührt
    with m.SessionLocal() as db:
        arule = m.Rule(tenant_id=1, name="AO", active=True, kind="news", push=True, attachments="pdf", ric="LZ1", ucr_ids="", group_ids="12",
                       priority=False, extra_params="", match_from="", match_subject="Anordnung", match_body="", extract_regex="",
                       require_regex=False, title_tpl="{subject}", text_tpl="Siehe Anhang", address_tpl="", stop=True, position=1)
        route = rules.plan(arule)
        assert route["route"] == "v2" and route["push"] is True and route["ntype"] == 3
        assert any("neuere DIVERA-Schnittstelle" in n for n in route["notes"]) and any("RIC wird mit Anhängen nicht übertragen" in n for n in route["notes"])
        assert rules.build_payload(arule, {"subject": "Anordnung"})["News"]["send_push"] is True
        arule.kind = "alarm"
        assert rules.plan(arule)["route"] == "v1" and rules.attach_mode(arule) == "", "Anhänge nur bei Mitteilungen"
        arule.kind, arule.attachments = "news", ""
        assert rules.plan(arule)["route"] == "v1", "ohne Anhänge bleibt alles wie bisher"
        arule.attachments = "pdf"
    # Hochladen: erst die Mitteilung, dann je Anhang ein Aufruf mit Titel und Beschreibung
    posts = []
    class _D:
        def __init__(self, code, data): self.status_code, self._data, self.text = code, data, json.dumps(data)
        def json(self): return self._data
    answers = []
    def fake_post(url, params=None, data=None, json=None, files=None, timeout=None):
        posts.append({"url": url, "key": (params or {}).get("accesskey"), "data": data, "json": json, "files": files})
        return answers.pop(0)
    keep_post = rules.httpx.post
    rules.httpx.post = fake_post
    try:
        news_payload = {"News": {"title": "AO", "text": "x", "notification_type": 2, "send_push": True}, "instructions": {}}
        two = [dict(found[0], description="Anhang aus der Mail „WG: Anordnung“"), dict(found[2])]
        answers[:] = [_D(200, {"success": True, "data": {"id": 4711}}), _D(200, {"success": True, "data": {}}), _D(200, {"success": True, "data": {}})]
        ok_, det_ = keep_send("persoenlich456", news_payload, two)
        assert ok_ and "Anordnung Hasenweg.pdf angehängt; baustelle.jpg angehängt" in det_, det_
        assert [p["url"].split("/api/v2/")[1] for p in posts] == ["news", "news/attachment/4711", "news/attachment/4711"]
        assert posts[1]["files"] == {"Attachment[upload]": ("Anordnung Hasenweg.pdf", b"%PDF-1.4 anordnung", "application/pdf")}
        assert posts[1]["data"] == {"Attachment[title]": "Anordnung Hasenweg.pdf", "Attachment[description]": "Anhang aus der Mail „WG: Anordnung“"}
        assert posts[2]["data"]["Attachment[description]"] == "baustelle.jpg" and {p["key"] for p in posts} == {"persoenlich456"}
        posts.clear()
        answers[:] = [_D(200, {"success": True, "data": {"id": 5}}), _D(413, {"success": False, "errors": ["zu groß"]})]
        ok_, det_ = keep_send("k", news_payload, [found[0]])
        assert not ok_ and "abgelehnt (HTTP 413" in det_ and len(posts) == 2, "Anhang abgelehnt = fehler, Mitteilung nicht doppelt"
        answers[:] = [_D(200, {"success": True, "data": {}})]
        ok_, det_ = keep_send("k", news_payload, [found[0]])
        assert not ok_ and "keine ID zurückgegeben" in det_
        assert keep_send("k", {"title": "v1"}, [found[0]]) == (False, "Anhänge lassen sich nur mit Mitteilungen über die neuere Schnittstelle senden.")
    finally:
        rules.httpx.post = keep_post

    # Regel speichern: Vorgabe keine Anhänge, Auswahl wird übernommen
    ATT = {"csrf": tok, "tenant_id": "1", "name": "Anordnung mit PDF", "position": "5", "source_id": "1", "kind": "news", "push": "1",
           "match_subject": "Anordnung", "title_tpl": "{subject}", "text_tpl": "Siehe Anhang", "active": "on", "stop": "on"}
    assert "Regel gespeichert" in c.post("/rules/save", data=ATT).text
    with m.SessionLocal() as db:
        att_rule = db.query(m.Rule).filter_by(name="Anordnung mit PDF").one()
        assert att_rule.attachments == "", "ohne Auswahl keine Anhänge"
        att_id = att_rule.id
    form_page = c.get(f"/rules/{att_id}/edit").text
    assert 'name="attachments"' in form_page and '<option value="" selected>Keine Anhänge</option>' in form_page
    c.post("/rules/save", data=dict(ATT, id=str(att_id), attachments="pdf"))
    with m.SessionLocal() as db:
        assert db.get(m.Rule, att_id).attachments == "pdf"
    assert '<option value="pdf" selected>' in c.get(f"/rules/{att_id}/edit").text and "mit Anhängen (nur PDF)" in c.get("/tenants/1").text
    c.post("/rules/save", data=dict(ATT, id=str(att_id), attachments="boese"))
    with m.SessionLocal() as db:
        assert db.get(m.Rule, att_id).attachments == ""
    # Prüfung gegen die letzten Nachrichten zeigt, was mitginge
    sources.RECENT["m365"] = lambda cfg, count: [
        {"from": "amt@stadt.example", "subject": "WG: Anordnung", "body": "x", "date": "", "ts": None, "ref": "1", "attachments": list(found)},
        {"from": "amt@stadt.example", "subject": "Anordnung ohne Datei", "body": "x", "date": "", "ts": None, "ref": "2", "attachments": []}]
    chk_att = c.post("/rules/check", data=dict(ATT, id=str(att_id), attachments="pdf")).text
    assert "Anhänge: Anordnung Hasenweg.pdf" in chk_att and "ohne Anhang" in chk_att and "baustelle.jpg" not in chk_att
    assert "Anhänge:" not in c.post("/rules/check", data=dict(ATT, id=str(att_id))).text

    # Automatischer Betrieb: Testmodus zeigt die Dateien, scharf werden sie übertragen
    seen_files = []
    rules.send_divera = lambda key, payload, files=None: seen_files.append((key, payload, files)) or (True, 'HTTP 200: {"success":true} | Anhänge: ok')
    try:
        with m.SessionLocal() as db:
            db.get(m.Rule, att_id).attachments = "pdf"; db.commit()
            src1 = db.get(m.Source, 1)
            assert rules.process_message(db, src1, {"from": "amt@stadt.example", "subject": "WG: Anordnung Test", "body": "x", "attachments": list(found)}) >= 1
            log_t = db.query(m.Log).filter_by(subject="WG: Anordnung Test").one()
            assert log_t.status == "test" and "Anhänge: Anordnung Hasenweg.pdf" in log_t.detail and not seen_files
            src1.tenant.test_mode = False; db.commit()
            rules.process_message(db, src1, {"from": "amt@stadt.example", "subject": "WG: Anordnung scharf", "body": "x", "attachments": list(found)})
            key_, pay_, files_ = seen_files[-1]
            assert key_ == "persoenlich456" and "News" in pay_ and [f["name"] for f in files_] == ["Anordnung Hasenweg.pdf"]
            assert files_[0]["description"] == "Anhang aus der Mail „WG: Anordnung scharf“" and files_[0]["data"] == b"%PDF-1.4 anordnung"
            rules.process_message(db, src1, {"from": "amt@stadt.example", "subject": "WG: Anordnung leer", "body": "x", "attachments": []})
            assert seen_files[-1][2] is None and "keine passenden Anhänge" in db.query(m.Log).filter_by(subject="WG: Anordnung leer").one().detail
            def broken_list():
                raise RuntimeError("Graph-Fehler 503")
            rules.process_message(db, src1, {"from": "amt@stadt.example", "subject": "WG: Anordnung kaputt", "body": "x", "attachments": broken_list})
            assert "Anhänge konnten nicht gelesen werden" in db.query(m.Log).filter_by(subject="WG: Anordnung kaputt").one().detail and seen_files[-1][2] is None
            src1.tenant.test_mode = True
            db.get(m.Rule, att_id).active = False; db.commit()
    finally:
        rules.send_divera = keep_send

    # Mitteilung von Hand mit Anhang: Datei bleibt bis zur Bestätigung liegen
    sent_hand = []
    rules.send_divera = lambda key, payload, files=None: sent_hand.append((key, payload, files)) or (True, 'HTTP 200: {"success":true} | Anhänge: AO.pdf angehängt')
    try:
        NEWSF = {"csrf": tok, "tenant_id": "1", "kind": "news", "notify": "default", "title": "Sperrung", "text": "Siehe Anhang", "grp": ["12"], "ric": "LZ1"}
        assert 'enctype="multipart/form-data"' in c.get("/news?tenant=1").text and 'name="files"' in c.get("/news?tenant=1").text
        assert 'name="files"' not in c.get("/alarms?tenant=1").text, "Anhänge nur bei Mitteilungen"
        askf = c.post("/send", data=NEWSF, files=[("files", ("AO.pdf", b"%PDF-hand", "application/pdf"))]).text
        token_ = re.search(r'name="upload" value="([\w-]+)"', askf).group(1)
        assert "Wirklich an DIVERA senden?" in askf and "AO.pdf (1 kB)" in askf and "eine RIC wird nicht übertragen" in askf and not sent_hand
        assert uploads.load(token_, 999) == [], "fremde Benutzer kommen nicht an die Datei"
        editf = c.post("/send", data=dict(NEWSF, upload=token_, edit="1")).text
        assert "Angehängt: <strong>AO.pdf</strong>" in editf and f'value="{token_}"' in editf
        donef = c.post("/send", data=dict(NEWSF, upload=token_, confirm="ja")).text
        key_h, pay_h, files_h = sent_hand[-1]
        assert "an DIVERA gesendet" in donef and key_h == "persoenlich456" and pay_h["News"]["send_push"] is True and pay_h["News"]["group"] == [12]
        assert [(f["name"], f["data"]) for f in files_h] == [("AO.pdf", b"%PDF-hand")] and files_h[0]["description"] == "Anhang zur Mitteilung „Sperrung“"
        assert uploads.load(token_, 1) == [] and not os.path.isdir(os.path.join(uploads.DIR, token_)), "nach dem Senden gelöscht"
        n_before = len(sent_hand)
        c.post("/send", data=dict(NEWSF, confirm="ja"))
        assert sent_hand[-1][2] is None and len(sent_hand) == n_before + 1, "ohne Datei ohne Anhang"
        dropped = c.post("/send", data=NEWSF, files=[("files", ("AO.pdf", b"%PDF", "application/pdf"))]).text
        tok_drop = re.search(r'name="upload" value="([\w-]+)"', dropped).group(1)
        assert "Anhänge" not in c.post("/send", data=dict(NEWSF, upload=tok_drop, drop_files="on")).text.split("Daten an die DIVERA-API")[0].split("<table")[1]
        keep_max = rules.ATTACH_MAX_BYTES
        rules.ATTACH_MAX_BYTES = 10
        assert "ist zu groß" in c.post("/send", data=NEWSF, files=[("files", ("gross.pdf", b"x" * 11, "application/pdf"))]).text
        rules.ATTACH_MAX_BYTES = keep_max
        too_many = [("files", (f"{i}.pdf", b"%PDF", "application/pdf")) for i in range(rules.ATTACH_MAX_COUNT + 1)]
        assert f"Höchstens {rules.ATTACH_MAX_COUNT} Anhänge" in c.post("/send", data=NEWSF, files=too_many).text
        nokey = c.post("/send", data=dict(NEWSF, tenant_id="2", grp=[]), files=[("files", ("AO.pdf", b"%PDF", "application/pdf"))]).text
        assert "fehlt bei dieser Löschgruppe der persönliche Accesskey" in nokey
        alarm_f = c.post("/send", data=dict(MAN, confirm="ja"), files=[("files", ("AO.pdf", b"%PDF", "application/pdf"))]).text
        assert "an DIVERA gesendet" in alarm_f and sent_hand[-1][2] is None and "News" not in sent_hand[-1][1], "Alarm ignoriert Dateien"
        os.utime(os.path.join(uploads.DIR, tok_drop) if os.path.isdir(os.path.join(uploads.DIR, tok_drop)) else uploads.DIR, (0, 0))
        old_tok = uploads.save([{"name": "alt.pdf", "data": b"%PDF"}], 1)
        os.utime(os.path.join(uploads.DIR, old_tok), (0, 0))
        uploads.prune()
        assert not os.path.isdir(os.path.join(uploads.DIR, old_tok)), "Liegengebliebenes wird aufgeräumt"
        assert uploads.clean_name("../../etc/passwd") == "passwd" and uploads.clean_name('a<b>"c.pdf') == "a_b__c.pdf" and uploads.load("../x", 1) == []
    finally:
        rules.send_divera = keep_send
    # Mitteilung aus einer eingegangenen Mail, ohne Regel
    keep_t, keep_f = sources.TESTERS["m365"], sources.FETCHERS["m365"]
    fetched = []
    long_body = "Sehr geehrte Damen und Herren,   \r\n\r\n\r\n\r\nanbei die Anordnung.\r\n" + "x" * 1200
    sources.TESTERS["m365"] = lambda cfg, count=10: {"message": "ok", "items": [
        {"ts": dt.datetime(2026, 11, 13, 13, 40), "from": "amt@stadt.example", "subject": "WG: verkehrsrechtliche Anordnung (Musterstadt, Neudorf, Dachsweg)", "preview": "", "ref": "AAA=1"},
        {"ts": dt.datetime(2026, 11, 13, 12, 0), "from": "info@verein.example", "subject": "Lesenacht", "preview": "", "ref": "AAA=2"}]}
    def fake_fetch(cfg, ref):
        fetched.append(ref)
        return {"id": "x", "from": "amt@stadt.example", "subject": "WG: verkehrsrechtliche Anordnung (Musterstadt, Neudorf, Dachsweg)",
                "body": long_body, "date": "", "attachments": [dict(a) for a in found]}
    sources.FETCHERS["m365"] = fake_fetch
    sent_mail = []
    rules.send_divera = lambda key, payload, files=None: sent_mail.append((key, payload, files)) or (True, 'HTTP 200: {"success":true}')
    try:
        newsp = c.get("/news?tenant=1").text
        assert "Aus einer eingegangenen Mail" in newsp and 'href="/news/mails?tenant=1#mails"' in newsp and "Übernehmen" not in newsp
        assert "Aus einer eingegangenen Mail" not in c.get("/alarms?tenant=1").text
        lst = c.get("/news/mails?tenant=1").text
        assert lst.index("Dachsweg") < lst.index("Lesenacht") and lst.count(">Übernehmen</button>") == 2 and "Leitstelle" in lst and not fetched
        took = c.post("/news/from-mail", data={"csrf": tok, "tenant_id": "1", "source_id": "1", "ref": "AAA=1"}).text
        assert fetched == ["AAA=1"] and "Übernommen aus der Mail" in took and "wurden gekürzt" in took
        title_v = re.search(r'name="title" value="([^"]*)"', took).group(1)
        assert title_v == "verkehrsrechtliche Anordnung (Musterstadt, Neudorf" and not title_v.startswith("WG")
        from app.main import short_title
        assert short_title("Kurz") == "Kurz" and short_title("Einladung zur Jahreshauptversammlung der Löschgruppe Musterdorf") == "Einladung zur Jahreshauptversammlung der"
        assert len(short_title("x" * 80)) == 50
        body_v = re.search(r'<textarea name="text"[^>]*>([^<]*)</textarea>', took).group(1)
        assert body_v.startswith("Sehr geehrte Damen und Herren,\n\nanbei") and len(body_v) == 1000 and body_v.endswith("…")
        assert 'name="mail_att" value="0"' in took and "Anordnung Hasenweg.pdf" in took and 'name="mail_att" value="0" checked' not in took
        assert "image001.png" not in took.split("Anhänge aus der Mail")[1].split("Anhang (optional)")[0], "eingebettete Bilder nicht anbieten"
        MAILF = {"csrf": tok, "tenant_id": "1", "kind": "news", "notify": "default", "title": "Sperrung Dachsweg", "text": "Siehe Anhang", "grp": ["12"],
                 "mail_src": "1", "mail_ref": "AAA=1", "mail_subject": "WG: verkehrsrechtliche Anordnung", "mail_from": "amt@stadt.example"}
        # ohne Haken: keine Datei
        c.post("/send", data=dict(MAILF, confirm="ja"))
        assert sent_mail[-1][2] is None and len(fetched) == 1
        with m.SessionLocal() as db:
            last_hand = db.query(m.Log).filter_by(source_name="Meldung von Hand").order_by(m.Log.id.desc()).first()
            assert "übernommen aus der Mail „WG: verkehrsrechtliche Anordnung“ von amt@stadt.example" in last_hand.detail
        # mit Haken: die Datei der Mail geht mit, über Bestätigung und Ablage
        askm = c.post("/send", data=dict(MAILF, mail_att=["0", "2"])).text
        assert "Anordnung Hasenweg.pdf" in askm and "baustelle.jpg" in askm and 'name="mail_att"' not in askm and len(fetched) == 2
        tok_m = re.search(r'name="upload" value="([\w-]+)"', askm).group(1)
        c.post("/send", data=dict(MAILF, upload=tok_m, confirm="ja"))
        assert [(f["name"], f["data"]) for f in sent_mail[-1][2]] == [("Anordnung Hasenweg.pdf", b"%PDF-1.4 anordnung"), ("baustelle.jpg", b"\xff\xd8foto")]
        assert len(fetched) == 2, "die Mail wird beim Bestätigen nicht noch einmal geholt"
        # Rechte und Zuordnung
        assert n1.get("/news/mails?tenant=1").status_code == 403 and n1.post("/news/from-mail", data={"csrf": n1t, "tenant_id": "1", "source_id": "1", "ref": "x"}).status_code == 403
        assert e.get("/news/mails?tenant=2").status_code == 404
        assert c.post("/news/from-mail", data={"csrf": tok, "tenant_id": "2", "source_id": "1", "ref": "AAA=1"}).status_code == 400
        sources.FETCHERS["m365"] = lambda cfg, ref: (_ for _ in ()).throw(RuntimeError("Graph-Fehler 404"))
        assert "Die Mail konnte nicht geladen werden" in c.post("/news/from-mail", data={"csrf": tok, "tenant_id": "1", "source_id": "1", "ref": "weg"}).text
        assert "Anhänge der Mail konnten nicht geladen werden" in c.post("/send", data=dict(MAILF, mail_att=["0"])).text
        sources.TESTERS["m365"] = lambda cfg, count=10: (_ for _ in ()).throw(RuntimeError("Graph-Fehler 502"))
        assert "„Leitstelle“: RuntimeError: Graph-Fehler 502" in c.get("/news/mails?tenant=1").text
        assert "kein aktives Postfach" in c.get("/news/mails?tenant=2").text
    finally:
        sources.TESTERS["m365"], sources.FETCHERS["m365"] = keep_t, keep_f
        rules.send_divera = keep_send

    rules.send_divera = lambda key, payload: hand.append((key, payload)) or (True, 'HTTP 200: {"success":true}')

    rules.send_divera = lambda key, payload: (False, "HTTP 500: kaputt")
    failed_send = c.post("/send", data=dict(MAN, confirm="ja")).text
    assert "Senden fehlgeschlagen" in failed_send and 'value="Probe {subject}"' in failed_send
    rules.send_divera = keep_send
    handlog = c.get("/logs").text
    assert "Meldung von Hand" in handlog and "ausgelöst von admin" in handlog
    assert e.post("/send", data=dict(MAN, csrf=et, tenant_id="2", confirm="ja")).status_code == 404
    assert n1.post("/send", data=dict(MAN, csrf=n1t, confirm="ja")).status_code == 403

    # ---------- Systemprotokoll ----------
    def sysrows(**where):
        with m.SessionLocal() as db:
            return [(r.level, r.category, r.message, r.detail, r.actor, r.tenant_name) for r in db.query(m.SystemEvent).filter_by(**where).order_by(m.SystemEvent.id)]
    logins = sysrows(category="Anmeldung")
    assert any(l[0] == "warnung" and "Fehlgeschlagene Anmeldung als „admin“" in l[2] and "falsches Passwort" in l[3] and "testclient" in l[3] for l in logins), logins[:3]
    assert any(l[0] == "info" and l[2] == "admin hat sich angemeldet" and l[4] == "admin" for l in logins)
    assert not any("test-passwort" in str(l) or "nein" == l[3] for l in sysrows()), "Passwörter stehen nie im Protokoll"
    groups_log = sysrows(category="Löschgruppe")
    assert groups_log[0][2] == "Löschgruppe „FF Musterstadt“: angelegt, Accesskey geändert" and "geheim123" not in str(groups_log)
    polls = [r for r in sysrows(category="Quelle") if "Leitstelle" in r[2]]
    assert sum("Abruf von „Leitstelle“ fehlgeschlagen" in r[2] for r in polls) == 1 and polls[-1][0] == "fehler" and "kaputt" in polls[-1][3] and polls[-1][5] == "FF Musterstadt"
    sources.POLLERS["m365"] = lambda cfg, state: (_ for _ in ()).throw(RuntimeError("kaputt"))
    worker.run_source(1); worker.run_source(1)
    assert sum("Abruf von „Leitstelle“ fehlgeschlagen" in r[2] for r in sysrows(category="Quelle")) == 1, "derselbe Fehler wird nicht bei jeder Abfrage neu protokolliert"
    sources.POLLERS["m365"] = lambda cfg, state: (_ for _ in ()).throw(RuntimeError("Anmeldung bei Microsoft fehlgeschlagen: Schlüssel abgelaufen"))
    worker.run_source(1)
    sources.POLLERS["m365"] = lambda cfg, state: ([], state)
    worker.run_source(1); worker.run_source(1)
    tail = [r[2] for r in sysrows(category="Quelle")][-2:]
    assert tail == ["Abruf von „Leitstelle“ fehlgeschlagen", "Verbindung zu „Leitstelle“ funktioniert wieder"], tail
    assert any("Schlüssel abgelaufen" in r[3] for r in sysrows(category="Quelle"))
    mails = sysrows(category="E-Mail-Versand")
    assert any(r[0] == "fehler" and "Einladung an „neu2“" in r[2] for r in mails) and any(r[0] == "info" and "Einladung an „neu1“ verschickt" in r[2] for r in mails)
    assert any(r[0] == "fehler" and "Testnachricht" in r[2] and "abgelehnt" in r[3] for r in mails)
    assert any("Benutzer „neu1“ angelegt" in r[2] and r[4] == "admin" for r in sysrows(category="Benutzer"))
    assert any("über den Einladungslink ein Passwort festgelegt" in r[2] for r in sysrows(category="Benutzer"))
    denied = sysrows(category="Berechtigung")
    assert any("Zugriff verweigert: GET /users" in r[2] and r[4] == "leser" for r in denied) and any(r[4] == "bearb" for r in denied)
    assert any(r[2].startswith("DIVERA Gateway") and "gestartet" in r[2] for r in sysrows(category="System"))
    assert any("Empfängerliste konnte nicht" in r[2] for r in sysrows(category="DIVERA"))
    keep_check, rules.check_key = rules.check_key, lambda key: {"status": 403, "ok": False, "info": "Nicht autorisiert"}
    c.post("/tenants/1/keycheck", data={"csrf": tok})
    rules.check_key = keep_check
    assert any(r[0] == "fehler" and "Schlüsselprüfung: Alarm-Accesskey der Einheit wurde abgelehnt" in r[2] and "HTTP 403" in r[3] for r in sysrows(category="DIVERA"))
    c.post("/tenants/save", data={"csrf": tok, "id": "1", "name": "FF Musterstadt", "active": "on"})   # Testmodus aus
    assert sysrows(category="Löschgruppe")[-1][:3] == ("warnung", "Löschgruppe", "Löschgruppe „FF Musterstadt“: Testmodus ausgeschaltet: ab jetzt wird an DIVERA gesendet")
    c.post("/tenants/save", data={"csrf": tok, "id": "1", "name": "FF Musterstadt", "active": "on", "test_mode": "on"})

    adminsys = c.get("/logs?view=system").text
    assert "Systemprotokoll" in adminsys and "Fehlgeschlagene Anmeldung" in adminsys and "funktioniert wieder" in adminsys and "Fehler in 24 Std." in adminsys
    assert "Fehlgeschlagene Anmeldung" not in c.get("/logs?view=system&category=Quelle").text and "Abruf von" in c.get("/logs?view=system&level=fehler").text
    assert "Fehler in 24 Stunden" in c.get("/").text
    with m.SessionLocal() as db:
        db.add(m.SystemEvent(level="fehler", category="Quelle", tenant_id=2, tenant_name="Andere Wehr", message="FREMDER-FEHLER")); db.commit()
    esys = e.get("/logs?view=system").text     # Bearbeiter, nur Löschgruppe 1, verwaltet keine Benutzer
    assert "Abruf von „Leitstelle“ fehlgeschlagen" in esys and "FREMDER-FEHLER" not in esys and "hat sich angemeldet" not in esys
    assert "Zugriff verweigert" not in esys and "Du siehst nur Einträge zu deinen Löschgruppen" in esys and "FREMDER-FEHLER" in adminsys.replace(adminsys, c.get("/logs?view=system").text)
    assert g.get("/logs?view=system").status_code == 403, "ohne Protokollrecht auch kein Systemprotokoll"
    # unerwarteter Programmfehler landet im Systemprotokoll
    import app.main as main_mod
    crash = TestClient(app, base_url="http://testserver", raise_server_exceptions=False)
    ct = csrf(crash.get("/login").text); crash.post("/login", data={"csrf": ct, "username": "neu3", "password": "festes-passwort-1"})
    real_directory = main_mod.directory_of
    main_mod.directory_of = lambda tenant: (_ for _ in ()).throw(ValueError("absichtlicher Testfehler"))
    boom = crash.get("/tenants/1")
    main_mod.directory_of = real_directory
    assert boom.status_code == 500 and "Systemprotokoll" in boom.text
    last_sys = sysrows(category="System")[-1]
    assert last_sys[0] == "fehler" and "Unerwarteter Fehler bei GET /tenants/1" in last_sys[2] and "absichtlicher Testfehler" in last_sys[3] and last_sys[4] == "neu3"

    # ---------- Lesestand: genau einmal übergeben, Zurücksetzen ----------
    def gm(key, received):
        return {"id": "g" + key, "internetMessageId": key, "subject": "S" + key, "from": {"emailAddress": {"address": "a@b.de"}},
                "body": {"content": "T"}, "receivedDateTime": received}
    inbox = []
    keep_graph, keep_token = sources._graph_messages, sources._graph_token
    sources._graph_token = lambda cfg: "tok"
    keep_body, sources._graph_body = sources._graph_body, lambda cfg, item: "T"
    sources._graph_messages = lambda cfg, params, limit=50: [x for x in inbox if x["receivedDateTime"] >= params["$filter"].split(" ge ")[1]]
    msgs0, st = sources.poll_m365({}, {})
    assert msgs0 == [] and st["recent"] == {} and st["since"].endswith("Z") and st["floor"] == st["since"], "erster Lauf merkt nur den Startpunkt"
    st = {"since": "2026-11-01T10:00:00Z", "floor": "2026-11-01T10:00:00Z", "recent": {}}
    inbox[:] = [gm("A", "2026-11-01T10:00:05Z"), gm("B", "2026-11-01T10:00:09Z"), gm("C", "2026-11-01T10:00:09Z")]
    got, st = sources.poll_m365({}, st)
    assert [x["id"] for x in got] == ["A", "B", "C"] and st["since"] == "2026-11-01T10:00:09Z" and set(st["recent"]) == {"A", "B", "C"}
    got, st2 = sources.poll_m365({}, st)
    assert got == [] and st2 == st, "ohne neue Mail wird nichts erneut geliefert"
    inbox.append(gm("D", "2026-11-01T10:00:09Z")); inbox.append(gm("E", "2026-11-20T08:00:00Z"))
    got, st = sources.poll_m365({}, st)
    assert [x["id"] for x in got] == ["D", "E"] and st["since"] == "2026-11-20T08:00:00Z" and st["recent"] == {"E": "2026-11-20T08:00:00Z"}
    got, st = sources.poll_m365({}, st)
    assert got == [], "auch nach Wochen nicht"
    got, st = sources.poll_m365({}, {"since": "2026-11-01T10:00:09Z"})   # Stand aus einer älteren Version ohne "seen"
    assert [x["id"] for x in got] == ["E"] and list(st["recent"]) == ["E"], "beim Umstieg wird die zuletzt gelesene Nachricht nicht noch einmal übergeben"
    got, st_old = sources.poll_m365({}, {"since": "2026-11-01T10:00:09Z", "seen": ["B", "C"]})   # Stand aus 1.28 bis 2.8.1
    assert [x["id"] for x in got] == ["D", "E"] and st_old["floor"] == "2026-11-01T10:00:09Z", "beim Umstieg sucht der erste Abruf wie bisher ab dem Lesestand"
    got, _ = sources.poll_m365({}, {"since": "2026-11-01T10:00:00Z", "seen": []})   # nach einem Zurücksetzen (alte Form)
    assert [x["id"] for x in got] == ["A", "B", "C", "D", "E"]
    got, _ = sources.poll_m365({}, {"since": "2026-11-01T10:00:00Z", "floor": "2026-11-01T10:00:00Z", "recent": {}})   # Zurücksetzen ab 2.8.2
    assert [x["id"] for x in got] == ["A", "B", "C", "D", "E"]
    # Zwei Mails kurz nacheinander, die frühere taucht erst später im Ordner auf (z. B. von einer Regel verschoben)
    visible = [gm("L2", "2026-12-12T14:30:20Z")]
    sources._graph_messages = lambda cfg, params, limit=50: [x for x in visible if x["receivedDateTime"] >= params["$filter"].split(" ge ")[1]]
    st = {"since": "2026-12-12T14:00:00Z", "floor": "2026-11-01T00:00:00Z", "recent": {}}
    got, st = sources.poll_m365({}, st)
    assert [x["id"] for x in got] == ["L2"] and st["since"] == "2026-12-12T14:30:20Z"
    visible.insert(0, gm("L1", "2026-12-12T14:30:05Z"))
    got, st = sources.poll_m365({}, st)
    assert [x["id"] for x in got] == ["L1"], "die frühere Mail geht nicht verloren"
    got, st = sources.poll_m365({}, st)
    assert got == [] and set(st["recent"]) == {"L1", "L2"}, "und keine wird doppelt geliefert"
    visible.append(gm("L0", "2026-12-12T13:55:00Z"))   # mehr als 30 Minuten zu spät: liegt außerhalb des Rückblicks
    visible.append(gm("L3", "2026-12-12T15:40:00Z"))
    got, st = sources.poll_m365({}, st)
    assert [x["id"] for x in got] == ["L3"] and set(st["recent"]) == {"L3"}, "Altes fällt aus dem Gedächtnis, Neues kommt"
    sources._graph_messages = lambda cfg, params, limit=50: [x for x in inbox if x["receivedDateTime"] >= params["$filter"].split(" ge ")[1]]
    got, _ = sources.poll_m365({}, {"since": "2026-11-20T08:10:00Z", "floor": "2026-11-20T08:05:00Z", "recent": {}})
    assert got == [], "vor Einrichtung oder Zurücksetzen der Quelle wird nie gesucht"
    sources._graph_messages, sources._graph_token, sources._graph_body = keep_graph, keep_token, keep_body

    # Zeitüberschreitung bei Microsoft: erst wiederholen, dann verständliche Meldung
    import httpx as _hx4
    tries = []
    class _Ok:
        status_code = 200
        def json(self): return {"value": []}
    def flaky(method, url, **kw):
        tries.append(method)
        if len(tries) < 3:
            raise _hx4.ReadTimeout("The read operation timed out")
        return _Ok()
    keep_req, keep_sleep = sources.httpx.request, sources.time.sleep
    sources.time.sleep = lambda seconds: None
    sources.httpx.request = flaky
    assert sources._request("GET", "https://graph.example/x").status_code == 200 and len(tries) == 3
    sources.httpx.request = lambda method, url, **kw: (_ for _ in ()).throw(_hx4.ReadTimeout("The read operation timed out"))
    try:
        sources._request("GET", "https://graph.example/x"); raise SystemExit("kein Fehler")
    except RuntimeError as exc:
        assert "nicht rechtzeitig geantwortet" in str(exc) and "nach 3 Versuchen" in str(exc)
    sources.httpx.request = lambda method, url, **kw: (_ for _ in ()).throw(_hx4.ConnectError("nix"))
    try:
        sources._request("POST", "https://login.example/x"); raise SystemExit("kein Fehler")
    except RuntimeError as exc:
        assert "Verbindung zu Microsoft gestört (ConnectError)" in str(exc)
    # der ganze Abrufweg (Anmeldung, Ordner, Nachrichten in Seiten) über die neue Funktion
    calls4 = []
    class _R4:
        status_code = 200
        def __init__(self, data): self._d = data
        def json(self): return self._d
        headers = {"content-type": "application/json"}
    hiccup = {"n": 0}
    def graph(method, url, **kw):
        params4 = kw.get("params") or {}
        calls4.append((method, url.split("/v1.0")[-1][:60], params4.get("$top"), params4.get("$select")))
        if "oauth2" in url: return _R4({"access_token": "t", "expires_in": 3600})
        if "page=2" in url: return _R4({"value": [dict(gm("P2", "2026-11-02T10:00:00Z"), bodyPreview="Anfang P2")]})
        if url.endswith("/messages/gP1"):
            hiccup["n"] += 1
            if hiccup["n"] == 1:           # einmal 502, dann geht es
                bad = _R4({}); bad.status_code = 502; return bad
            return _R4({"body": {"content": " Voller Text P1 "}})
        if str(params4.get("$filter", "")).split(" ge ")[-1] > "2026-11-01T10:00:00Z":   # Microsoft liefert nur, was zum Filter passt
            return _R4({"value": [dict(gm("P2", "2026-11-02T10:00:00Z"), bodyPreview="Anfang P2")]})
        if url.endswith("/messages/gP2"):  # diese Nachricht lässt sich nie laden
            bad = _R4({}); bad.status_code = 502; return bad
        return _R4({"value": [dict(gm("P1", "2026-11-01T10:00:00Z"), bodyPreview="Anfang P1")], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next?page=2"})
    sources.httpx.request = graph
    CFG4 = {"tenant_id": "d", "client_id": "c", "client_secret": "s", "mailbox": "a@b.de", "folder": "inbox"}
    got, st = sources.poll_m365(CFG4, {"since": "2026-10-01T00:00:00Z", "seen": []})
    assert [x["id"] for x in got] == ["P1", "P2"] and st["since"] == "2026-11-02T10:00:00Z" and calls4[0][0] == "POST", calls4
    assert calls4[1][2] == "25" and "body," not in calls4[1][3] and "bodyPreview" in calls4[1][3], "die Liste kommt ohne Texte"
    assert got[0]["body"] == "Voller Text P1" and got[1]["body"] == "Anfang P2", "Text einzeln geholt; scheitert das, gilt der Textanfang"
    assert sum(1 for x in calls4 if x[0] == "POST") == 1, "Token wird wiederverwendet"
    before4 = len(calls4)
    assert sources.poll_m365(CFG4, st)[0] == [] and len(calls4) == before4 + 1, "ohne neue Mail nur die Listenabfrage, kein Text und keine neue Anmeldung"
    flaky_status = {"n": 0}
    def storm(method, url, **kw):
        flaky_status["n"] += 1
        bad = _R4({}); bad.status_code = 502; bad.text = ""; return bad
    sources.httpx.request = storm
    try:
        sources._graph_messages(CFG4, {"$top": "1"}); raise SystemExit("kein Fehler")
    except RuntimeError as exc:
        assert "vorübergehende Störung (HTTP 502), auch nach 3 Versuchen" in str(exc) and flaky_status["n"] == 3, str(exc)
    sources._TOKENS.clear(); sources._FOLDERS.clear()
    looked = []
    def sub(method, url, **kw):
        looked.append(url.split("/v1.0")[-1])
        if "oauth2" in url: return _R4({"access_token": "t", "expires_in": 3600})
        if url.endswith("/childFolders"): return _R4({"value": [{"id": "ORDNER-ID"}]})
        return _R4({"value": []})
    sources.httpx.request = sub
    SUB = dict(CFG4, folder="Posteingang/Alarme")
    sources._graph_messages(SUB, {"$top": "1"}); sources._graph_messages(SUB, {"$top": "1"})
    assert sum(1 for u in looked if u.endswith("/childFolders")) == 1 and looked[-1].endswith("/mailFolders/ORDNER-ID/messages"), looked
    sources._TOKENS.clear(); sources._FOLDERS.clear()
    sources.httpx.request, sources.time.sleep = keep_req, keep_sleep

    class FakeImap:
        mails = {1: "Sat, 31 Oct 2026 08:00:00 +0000", 2: "Sun, 01 Nov 2026 09:00:00 +0000", 3: "Sun, 01 Nov 2026 12:00:00 +0000", 4: "Mon, 02 Nov 2026 07:00:00 +0000"}
        def response(self, name): return ("OK", [b"77"])
        def uid(self, cmd, *args):
            if cmd == "search":
                crit = args[1]
                if crit == "ALL": picked = sorted(self.mails)
                elif crit.startswith("SINCE"): FakeImap.asked = crit; picked = [u for u in sorted(self.mails) if u >= 1]
                else: low = int(crit.split()[1].split(":")[0]); picked = [u for u in sorted(self.mails) if u >= low] or [max(self.mails)]
                return "OK", [" ".join(str(u) for u in picked).encode()]
            raw = f"From: x@y.de\r\nSubject: M{args[0]}\r\nDate: {self.mails[int(args[0])]}\r\n\r\nText".encode()
            return "OK", [(b"x", raw), b")"]
        def logout(self): pass
    keep_conn, sources._imap_connect = sources._imap_connect, lambda cfg: FakeImap()
    got, ist = sources.poll_imap({}, {})
    assert got == [] and ist == {"uidvalidity": "77", "last_uid": 4}
    got, ist = sources.poll_imap({}, {"rewind": "2026-11-01T10:00:00Z"})
    assert [x["subject"] for x in got] == ["M3", "M4"] and ist == {"uidvalidity": "77", "last_uid": 4} and FakeImap.asked == "SINCE 31-Oct-2026"
    FakeImap.mails[5] = "Mon, 02 Nov 2026 08:00:00 +0000"
    got, ist = sources.poll_imap({}, ist)
    assert [x["subject"] for x in got] == ["M5"] and ist["last_uid"] == 5 and sources.poll_imap({}, ist)[0] == []
    sources._imap_connect = keep_conn

    resetpage = c.get("/sources/1/reset").text
    assert "Lesestand zurücksetzen: Leitstelle" in resetpage and "Testmodus" in resetpage and 'type="datetime-local"' in resetpage
    # Nachsenden: einzelne Nachrichten erneut durch die gespeicherten Regeln schicken
    assert 'href="/sources/1/resend">Nachsenden</a>' in c.get("/tenants/1").text and "Zurücksetzen</a>" not in c.get("/tenants/1").text
    resend_ts = dt.datetime(2026, 11, 13, 7, 35)
    sources.RECENT["m365"] = lambda cfg, count: [
        {"from": "leitstelle@kreis.example", "subject": "Alarm nachsenden", "body": body, "date": "", "ts": resend_ts, "ref": "R=1"},
        {"from": "x@y.example", "subject": "Rundschreiben", "body": "nichts", "date": "", "ts": resend_ts, "ref": "R=2"}]
    rs = c.get("/sources/1/resend").text
    assert "Nachrichten nachsenden: Leitstelle" in rs and rs.count('name="back" value="resend"') == 1 and "keine Regel passt" in rs
    assert 'value="R=1"' in rs and 'value="R=2"' not in rs and "kein Eintrag" in rs and "Lesestand zurücksetzen" in rs
    sources.FETCHERS["m365"] = lambda cfg, ref: {"id": "resend-" + ref, "from": "leitstelle@kreis.example", "subject": "Alarm nachsenden", "body": body, "ts": None}
    with m.SessionLocal() as db:
        state_before = db.get(m.Source, 1).state
    for _ in range(2):   # auch mehrfach: Nachsenden ist unabhängig vom Lesestand
        back = c.post("/sources/1/process", data={"csrf": tok, "ref": "R=1", "back": "resend"})
        assert "Nachrichten nachsenden" in back.text and "Alarm nachsenden“ verarbeitet, 1 Regel hat gegriffen" in back.text
    with m.SessionLocal() as db:
        assert db.get(m.Source, 1).state == state_before
        assert db.query(m.Log).filter(m.Log.subject == "Alarm nachsenden").count() == 2
    assert "kein Eintrag" not in c.get("/sources/1/resend").text.split("Alarm nachsenden")[1].split("Rundschreiben")[0]
    assert c.get("/sources/2/resend").status_code == 400, "Webhooks haben keinen Ordner"
    sources.RECENT["m365"] = lambda cfg, count: (_ for _ in ()).throw(RuntimeError("Graph-Fehler 502"))
    assert "konnten nicht geladen werden" in c.get("/sources/1/resend").text
    assert e.get("/sources/1/reset").status_code == 403 and e.post("/sources/1/reset", data={"csrf": et, "mode": "now"}).status_code == 403, "nur für Administratoren"
    assert c.get("/sources/2/reset").status_code == 400, "Webhooks haben keinen Lesestand"
    assert "Datum und Uhrzeit wählen" in c.post("/sources/1/reset", data={"csrf": tok, "mode": "since", "since": ""}).text
    assert "in der Vergangenheit" in c.post("/sources/1/reset", data={"csrf": tok, "mode": "since", "since": "2099-01-01T10:00"}).text
    with m.SessionLocal() as db:
        db.add(m.Processed(source_id=1, key="alt-1")); db.add(m.Processed(source_id=2, key="webhook-bleibt")); db.commit()
    rr = c.post("/sources/1/reset", data={"csrf": tok, "mode": "since", "since": "2026-11-01T11:00"})
    assert "liest Nachrichten ab 01.11.2026 11:00 erneut" in rr.text
    with m.SessionLocal() as db:
        s1 = db.get(m.Source, 1)
        assert json.loads(s1.state) == {"since": "2026-11-01T10:00:00Z", "floor": "2026-11-01T10:00:00Z", "recent": {}} and s1.last_poll is None, s1.state   # 11:00 Berlin = 10:00 UTC
        assert db.query(m.Processed).filter_by(source_id=1).count() == 0 and db.query(m.Processed).filter_by(source_id=2).count() >= 1
    assert sysrows(category="Quelle")[-1][:3] == ("warnung", "Quelle", "Lesestand von „Leitstelle“ zurückgesetzt: liest Nachrichten ab 01.11.2026 11:00 erneut")
    # zurückgesetzt und abgerufen: die schon einmal übergebene Nachricht läuft noch einmal durch die Regeln
    sources.POLLERS["m365"] = lambda cfg, state: ([{"id": "m-1", "from": "ls@x.de", "subject": "Alarm nochmal", "body": body, "date": "",
                                                    "ts": dt.datetime(2026, 11, 1, 10, 30, tzinfo=dt.timezone.utc)}], {"since": "x", "seen": ["m-1"]})
    assert worker.run_source(1)["new"] == 1 and worker.run_source(1)["new"] == 0 and "Alarm nochmal" in c.get("/logs").text
    assert "beginnt ab jetzt neu" in c.post("/sources/1/reset", data={"csrf": tok, "mode": "now"}).text
    with m.SessionLocal() as db:
        assert db.get(m.Source, 1).state == "{}"
    # Höchstalter je Quelle im Formular
    assert 'name="max_age"' in c.get("/sources/1/edit").text
    assert 'name="send_delay" min="0" max="300" value="10"' in c.get("/sources/1/edit").text
    c.post("/sources/save", data={"csrf": tok, "id": "1", "name": "Leitstelle", "directory_id": "dir-1", "client_id": "cid", "mailbox": "a@b.de",
                                  "folder": "inbox", "active": "on", "max_age": "30"})
    with m.SessionLocal() as db:
        assert db.get(m.Source, 1).config["max_age"] == 30 and db.get(m.Source, 1).config["client_secret"] == "s3cret"
    assert 'name="max_age" min="0" max="100000" value="30"' in c.get("/sources/1/edit").text

    # Rechte wirken sofort, auch in laufenden Sitzungen
    c.post("/users/save", data=dict(VIEW, id=str(leser_id), p_rules="0", tenant=["2"]))
    assert v.get("/tenants/1").status_code == 404 and v.get(f"/rules/{other_rule}/edit").status_code == 403
    assert "Automatische Regeln" not in v.get("/tenants/2").text and "Regel anlegen" not in v.get("/tenants/2").text
    c.post(f"/users/{leser_id}/delete", data={"csrf": tok})
    assert v.get("/", follow_redirects=False).status_code == 303, "gelöschter Benutzer ist abgemeldet"

    c.post("/logout", data={"csrf": tok})
    assert c.get("/logs", follow_redirects=False).status_code == 303 and c.get("/help", follow_redirects=False).status_code == 303
    with m.SessionLocal() as db:
        gone = db.query(m.User).filter_by(username="admin").one()
        assert gone.last_seen is None and gone.last_login is not None, "nach dem Abmelden sofort nicht mehr angemeldet"

print("Alle Prüfungen bestanden.")
