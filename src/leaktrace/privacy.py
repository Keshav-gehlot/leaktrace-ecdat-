"""The terms and privacy notice people see before LeakTrace records anything about them.

One text for the Windows/macOS/Linux app, the Android app and the web console. The organisation
fills in who it is (`POST /privacy/policy`); the server builds the notice from that and refuses
devices and people until they have agreed to the current version. A changed policy is a new
version, so everybody is asked again.

The items follow GDPR Article 13 and, for India, section 5 of the DPDP Act 2023 with rule 3 of
the DPDP Rules 2025. docs/PRIVACY.md maps each requirement to the code and lists what only the
organisation can do. This is not legal advice, and nobody qualified has reviewed the text.
"""

from __future__ import annotations

import hashlib
import json
import re
import time

REGIONS = ("eu", "in")
_TEXT = {"organisation": "", "contact": "", "officer": "", "authority": "", "recipients": "", "transfers": "",
         "basis_eu": "GDPR Article 6(1)(f): the legitimate interest in keeping its documents confidential",
         "basis_in": "your consent (Digital Personal Data Protection Act 2023, section 6)"}
_DAYS = {"keep_days": 365, "evidence_days": 1095}
ANSWERS = ("agreed", "declined", "withdrawn")
REQUESTS = ("access", "correct", "erase", "object", "complaint")
REPLY_DAYS = 30
PARTS = ("mail", "drive")            # what people can connect (connect.py)
# whole domains that belong to nobody's organisation; one exact address there is allowed, for a test
PUBLIC_MAIL = frozenset("gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com yahoo.co.in yahoo.in ymail.com icloud.com "
                        "me.com mac.com aol.com proton.me protonmail.com pm.me gmx.com gmx.de gmx.net web.de mail.com rediffmail.com "
                        "zohomail.com zohomail.in yandex.com yandex.ru mail.ru qq.com 163.com fastmail.com tutanota.com tuta.com".split())


def domains(text: str) -> list[str]:
    """'example.org, asha@gmail.com' as a list; ValueError for what is neither, and for public mail services."""
    out = [d for d in re.split(r"[\s,;]+", text.lower()) if d]
    for d in out:
        host = d.rsplit("@", 1)[-1]
        if not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", host) or d.count("@") > 1 or d.startswith("@"):
            raise ValueError(f"'{d}' is neither a domain such as example.org nor an address")
        if d in PUBLIC_MAIL:
            raise ValueError(f"{d} is for private accounts. Name your organisation's own domain, or single test addresses")
    return list(dict.fromkeys(out))


def policy_from(given: dict) -> dict:
    """The organisation's settings with defaults filled in; ValueError says what is missing or wrong."""
    unknown = set(given) - set(_TEXT) - set(_DAYS) - {"regions", "accounts", "work_domains", "personal_copies", "sealed", "sealed_only", "backups"}
    if unknown:
        raise ValueError(f"unknown privacy settings: {', '.join(sorted(unknown))}")
    p = {k: str(given.get(k) or default).strip()[:500] for k, default in _TEXT.items()}
    for k, default in _DAYS.items():
        p[k] = int(default if given.get(k) in (None, "") else given[k])      # 0 is a wrong answer, not a missing one
        if not 1 <= p[k] <= 36500:
            raise ValueError(f"{k} must be between 1 and 36500")
    p["regions"] = [r for r in REGIONS if r in (given.get("regions") or REGIONS)]
    if not p["regions"]:
        raise ValueError("regions must name eu, in or both")
    if not p["organisation"] or not p["contact"]:
        raise ValueError("the notice needs the organisation's name and a contact")
    p["accounts"] = [a for a in PARTS if a in (given.get("accounts") or ())]       # live mail and Drive accounts (connect.py)
    p["personal_copies"], p["sealed"] = bool(given.get("personal_copies")), bool(given.get("sealed"))       # personal.py, sealed.py
    p["sealed_only"], p["backups"] = bool(given.get("sealed_only")), bool(given.get("backups"))             # sealed.py, ops.py
    if p["sealed_only"] and not p["sealed"]:
        raise ValueError("only sealed documents and mail can be asked for when sealing is allowed")
    p["work_domains"] = ", ".join(domains(str(given.get("work_domains") or "")))
    if p["accounts"] and not p["work_domains"]:
        raise ValueError("connected accounts need the organisation's own mail domains")
    return p


def warnings(p: dict) -> list[str]:
    """What the organisation should look at before it relies on this notice."""
    out = []
    if "in" in p["regions"] and min(p["keep_days"], p["evidence_days"]) < 365:
        out.append("India: rule 8(3) of the DPDP Rules 2025 asks for at least one year of logs (in force 13 May 2027).")
    if "eu" in p["regions"]:
        out.append("EU: do a data protection impact assessment before monitoring staff (GDPR Article 35).")
        if "consent" in p["basis_eu"].lower():
            out.append("EU: consent is rarely valid between employer and employee (EDPB Guidelines 05/2020, paragraph 21).")
        if p.get("accounts"):
            out.append("EU: looking into work mail needs clear notice in advance, a reason that weighs enough, and no milder way to "
                       "reach the same (European Court of Human Rights, Barbulescu v. Romania, 2017, paragraph 121). Write these down first, "
                       "and ask your works council if you have one.")
    if not p["officer"]:
        out.append("No data protection officer is named. Check whether you must have one.")
    return out


def notice(p: dict) -> dict:
    """The notice as plain data; `version` changes with every change of its words."""
    org, eu, india = p["organisation"], "eu" in p["regions"], "in" in p["regions"]
    grounds = ([f"In the EU: {p['basis_eu']}."] if eu else []) + ([f"In India: {p['basis_in']}."] if india else [])
    complain = []
    if eu:
        complain.append(f"In the EU you can complain to {p['authority'] or 'the data protection authority of your country'}.")
    if india:
        complain.append("In India, raise it with the contact above first; you can then complain to the Data Protection "
                        "Board of India. You may also name somebody to use your rights for you.")
    accounts, work = p.get("accounts") or [], p.get("work_domains", "")
    does, recorded = [], []
    if "mail" in accounts:
        does.append(f"If you connect your work mail account ({work}): the server looks at the messages you send from then on. It reads who a "
                    f"message goes to, and opens it only if that is somebody outside {work}, to compare its text and files with the protected "
                    "documents. It never opens mail you receive.")
    if "drive" in accounts:
        does.append(f"If you connect your work Google Drive ({work}): the server reads the list of the files you own, with their names and who "
                    f"can open them. It opens a file only if somebody outside {work}, or anyone with the link, can open it.")
    if accounts:
        does.append("Connecting an account is your choice, and nothing else in LeakTrace depends on it. LeakTrace can only read there. You can "
                    "disconnect at any time on your own page in the console. Never connect a private account.")
        recorded.append("For an account you connected: its address, an encrypted permission to read it (from another mail server, the app password "
                        "you typed, encrypted), when it was last looked at, and how many messages or files were opened. For each match: which protected "
                        "document it is and how closely, a fingerprint (hash), when it was sent or found, the name of a file in Drive, and the "
                        "domains, not the names, of the people outside. The messages and files themselves are not kept.")
    if p.get("sealed"):
        does.append("Some documents are sealed: they open only with the help of a witness, a second computer that holds half of the key. LeakTrace mail can be "
                    "sealed too. Then only the sender and the people addressed can read it; the server cannot, and does not compare it with the protected documents.")
        if p.get("sealed_only"):
            does.append("New documents and messages are taken in sealed form only. What was here before stays as it was.")
        recorded.append("For a sealed document you open: the witness keeps the document's ID, the time and the ID of your key, not your name. For a sealed message: "
                        "who sent it to whom, when, and its size. What is in it cannot be read here.")
    if p.get("personal_copies"):
        does.append("Some documents are given out as personal copies: small things in the wording differ from person to person. If a copy is found, its wording "
                    "is compared with what each person received, and with what two or three people received together, in case they mixed their copies. Then all of them "
                    "are named, although some may have nothing to do with it. This is an experiment. A match is a lead for a person to check, not proof.")
        recorded.append("For a personal copy: that you received one, and a value (commitment) that hides which wording it has. The wording itself is kept by the "
                        "witnesses, on other computers and without your name, and is shown to the security team only if a found copy fits it.")
    sections = [
        ("Who is responsible", [f"{org}. Contact: {p['contact']}.",
                                *([f"Data protection officer: {p['officer']}."] if p["officer"] else [])]),
        ("What LeakTrace does", [
            f"It looks for copies of {org}'s protected documents, to find and investigate leaks.",
            "On a computer, it checks files in Downloads, Documents, Desktop and cloud folders; on an Android phone, only in "
            "Download and Documents. It does so in the background, also after a restart. The check happens on the device. "
            "Files that do not match stay there and are not reported.",
            f"The app keeps itself up to date. It gets new versions from {org}'s server and installs only signed ones.",
            "When you open a protected document through LeakTrace, that is recorded.",
            "A document you may only look at is shown as pictures of its pages. Your name, the time and a code are on every page. If a photo "
            "or screenshot of such a page is handed in, the code shows whose view it was.",
            "You can hand in a copy you came across, for example in a chat. LeakTrace itself never looks into your chats. The server "
            "compares what you hand in with the protected documents and does not keep it. The organisation can also give people outside a "
            "link to hand in a copy; their names are not recorded.",
            f"It looks for copies on public web pages that {org} chooses. There it never signs in, and it does not read private "
            "accounts, groups or messages.",
            *does,
            f"It has its own mail. Your address there works only between people of {org}. Before a message is delivered, the "
            "server compares its text and files with the protected documents, and does not deliver it if somebody it is "
            "addressed to may not open one of them."]),
        ("What is recorded", [
            "Your name, your role, the groups you are in, the documents shared with you and until when, the public halves of your own "
            "signing keys, and the name given to this device.",
            "Each protected document you open or are refused, and when. An administrator can also record that you were given "
            "one; that does not depend on your answer here.",
            "For each matching file: its name and folder, a fingerprint (hash) of the file, which protected document it "
            "matches and how closely, and when it was found.",
            "For each copy you hand in: your name, when, a fingerprint (hash) of it, what you write about where you saw it, and whether it "
            "matches a protected document.",
            "Mail in LeakTrace: your address, which others with an address can see together with your name; the messages and files "
            "you send or receive, stored encrypted; who sent them to whom and when; a fingerprint (hash) of each file; which "
            "messages you have read and which files you saved; and messages that were not delivered.",
            *recorded,
            "When this device was last in contact, your answer to this notice, and requests you make."]),
        ("What is not recorded", [
            ("Also from connected accounts: the contents of messages and files, and anything about the ones that do not match. " if accounts else "")
            + "Outside LeakTrace's own mail: the contents of your files, messages, mail, calls, contacts, photos, location, browsing, passwords or typing."]),
        ("Legal ground", grounds),
        ("Your choice", [
            "You can say no. Then nothing is recorded from this device and you cannot open protected documents with "
            f"LeakTrace. Ask {p['contact']} for another way to work.",
            "You can stop at any time with one click in the same app. What was recorded before stays lawful, and you can "
            "ask for it to be erased."]),
        ("Who sees it", [f"Administrators and the security team of {org}.",
                         "A message in LeakTrace's mail: in the program, only its sender and the people it is addressed to. Whoever "
                         "runs the server computer could technically read it too.",
                         f"Others: {p['recipients'] or 'nobody'}.",
                         f"Sent to other countries: {p['transfers'] or 'no'}."]),
        ("How long it is kept", [
            f"Findings, device, mail and request records: {p['keep_days']} days. Who received which document: "
            f"{p['evidence_days']} days.",
            f"Messages and their files: {p['keep_days']} days, or until everybody who has them deletes them.",
            "After that the details are erased, or, if an open investigation needs them, when it ends. The tamper-evident "
            "log keeps only a number that no longer leads to you.",
            *(["Encrypted backups are made in case the server breaks. What was erased stays in them until they are deleted, 7 days later."] if p.get("backups") else [])]),
        ("How it is used", [
            "A match is a lead for a person to check. It is not proof that you leaked anything, and nothing about you is "
            "decided automatically."]),
        ("Your rights", [
            "You can see your data, get a copy, have it corrected or erased, and object to its use. Use the buttons in the "
            f"app or write to the contact. You get an answer within {REPLY_DAYS} days.", *complain]),
    ]
    out = {"title": "Terms and privacy notice", "sections": [{"heading": h, "text": t} for h, t in sections],
           "agree": "I am 18 or older and I agree", "decline": "I do not agree"}
    return out | {"version": hashlib.sha384(json.dumps(out, sort_keys=True).encode()).hexdigest()[:32]}


def as_text(n: dict) -> str:
    """The notice for a plain text view."""
    return "\n\n".join(s["heading"].upper() + "\n" + "\n".join("• " + t for t in s["text"]) for s in n["sections"])


# --- a person's own data in words, for the apps ---
ASK = {"access": "Tell me what you hold about me, and why", "correct": "Correct something that is wrong", "erase": "Erase what is recorded about me",
       "object": "I object to this processing", "complaint": "I have a complaint"}
HAPPENED = {
    "account.created": "Your account was made", "account.address": "You got the address {address}", "account.role": "Your role became {role}",
    "device.enrolled": "The device {label} was connected", "device.revoked": "A device was removed", "notice.answered": "Your answer to the privacy notice: {answer}",
    "keys.enrolled": "Your public keys were noted", "user.token_issued": "A sign-in key was made for you", "user.tokens_revoked": "Your sign-in keys were ended",
    "user.password_set": "A password was set", "document.released": "You got the document {doc}", "release.person": "",
    "access.denied": "You could not open {doc}: {why}", "key.released": "The key for {doc} was given to you", "key.refused": "The key for {doc} was refused: {why}",
    "personal.asked": "You asked for your personal copy of {doc}", "personal.fits": "A copy of {doc} that was found was compared, and yours fits",
    "personal.together": "A copy of {doc} that was found was compared, and yours fits together with others",
    "finding.device": "A copy of {doc} was found on your device: {path}", "finding.mail": "A copy of {doc} was found in mail you sent outside",
    "finding.drive": "A copy of {doc} was found in a file you share outside", "drive.closed": "The copy of {doc} in your files is no longer open to people outside",
    "finding.identified": "A test mark in a file named you for {doc}. This mark is for tests only and is no evidence",
    "finding.screen": "A picture was handed in that shows a page of {doc} with your name", "report.received": "You handed something in",
    "soc.viewed": "You looked at records of the security team", "soc.case": "You wrote a note on a case", "audit.checked": "You checked the log",
    "web.copy_opened": "You opened a kept web page", "package.made": "You saved an evidence package",
    "mail.sent": "You sent a message in LeakTrace", "mail.received": "A message in LeakTrace arrived for you", "mail.file_saved": "You saved a file from a message",
    "mail.blocked": "A message was not sent: it holds {doc}", "account.connected": "You connected the work account {address}",
    "account.disconnected": "A work account was disconnected", "group.member": "You were added to a group", "group.member_left": "You left a group",
    "document.shared": "{doc} was shared with you", "document.unshared": "{doc} is no longer shared with you",
    "privacy.request": "You asked the organisation something", "privacy.reply": "The organisation answered you"}


class _Gaps(dict):
    def __missing__(self, key: str) -> str:
        return "(not noted)"


def data_as_text(d: dict) -> str:
    """What `GET /me/data` returns, in words. The JSON itself holds every detail."""
    day = lambda at: time.strftime("%d %b %Y, %H:%M", time.localtime(at))       # noqa: E731
    until = lambda e: f", until {day(e)}" if e else ""                          # noqa: E731
    events = d.get("events", [])
    answers = {e["detail"].get("request"): e for e in events if e["kind"] == "privacy.reply"}
    asked = []
    for e in reversed([e for e in events if e["kind"] == "privacy.request"]):
        a = answers.get(e["log_index"])
        asked.append(f"{ASK.get(e['detail'].get('kind'), 'Your request')}, asked {day(e['at'])}" + (f": {e['detail']['text']}" if e["detail"].get("text") else "")
                     + (f"\n  Answer of {day(a['at'])}: {a['detail'].get('reply', '')}" if a else f"\n  No answer yet. It is due by {day(e['at'] + REPLY_DAYS * 86400)}."))
    mails, accounts = d.get("mail", {}), d.get("connected_accounts", [])
    happened = []
    for e in reversed(events):
        said = HAPPENED.get(e["kind"], e["kind"])
        if said:                        # "" is a second entry about the same thing
            happened.append(f"{day(e['at'])}  {said.format_map(_Gaps({k: v for k, v in e['detail'].items() if isinstance(v, (str, int))} | {'doc': e.get('doc_id') or 'a document'}))}")
    parts = [("You", [f"{d['name']}, role {d['role'] or 'none'}, since {day(d['created_at'])}"] + [f"Address in LeakTrace: {mails['address']}"] * bool(mails.get("address"))),
             ("What you asked", asked),
             ("Your devices", [f"{x['label'] or 'unnamed'}: " + ("removed" if x["revoked"] else f"last contact {day(x['last_seen'])}" if x.get("last_seen") else "no contact yet") for x in d.get("devices", [])]),
             ("Groups and documents shared with you", [f"Group {g['name']}{until(g.get('ends'))}" for g in d.get("groups", [])]
              + [f"{s['doc_id']}{', to look at only' if s.get('look_only') else ''}{until(s.get('ends'))}" for s in d.get("shared_with_me", [])]),
             ("Work accounts you connected", [f"{x['address']}, since {day(x['added_at'])}" for x in accounts]),
             ("Mail in LeakTrace", [f"{(n := len(mails['messages']))} message{'s' if n > 1 else ''}"] if mails.get("messages") else []),
             ("What happened, newest first", happened),
             ("Not shown here", [d["not_included"]] if d.get("not_included") else [])]
    return "\n\n".join(h.upper() + "\n" + "\n".join("• " + line for line in lines) for h, lines in parts if lines)
