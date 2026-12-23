"""Draws docs/architecture/er_*.svg and writes docs/architecture/tables.md from a real PostgreSQL database.

    python scripts/schema_diagram.py "postgresql://user@/empty_database"

It lets the server make its tables in the empty database, then runs docs/architecture/schema.sql on top, and reads both from the
database's own catalogue. So the diagrams show what PostgreSQL accepted, not what somebody drew. Needs Graphviz (dot)."""
import subprocess
import sys
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
OUT = ROOT / "docs" / "architecture"
# domain: (title, tables). Every table belongs to one; the run stops if one is missing here.
DOMAINS = {
    "people": ("People and access", "accounts devices recipient_keys user_tokens logins notice_answers people_groups group_members"),
    "documents": ("Documents and release", "documents document_contents document_roles shares files rewrites objects releases key_requests look_sessions"),
    "log": ("Evidence log", "events heads cosignatures witnesses log_nodes verifications evidence_packages package_entries"),
    "findings": ("Findings and cases", "findings finding_people cases case_findings"),
    "crypto": ("Cryptography and renewal (ECDAT)", "algorithms algorithm_parts key_versions crypto_scans crypto_assets crypto_dependencies evidence_algorithms renewals renewal_runs"),
    "places": ("Where copies are looked for", "watches web_pages web_copies connections connected_items hand_in_links hand_in_waiting"),
    "personal": ("Personal copies and sealed documents", "personal_docs personal_draws personal_shares personal_copies personal_answers personal_fits personal_groups witness_boxes sealed_docs sealed_halves"),
    "mail": ("LeakTrace's own mail", "mailboxes mails mail_to mail_files"),
    "work": ("Work and settings", "settings outbox idempotency_keys telemetry schema_migrations"),
}
COLOUR = {"people": "#e8eef0", "documents": "#dcebe8", "log": "#cfe3df", "findings": "#f3e2d3", "crypto": "#efe6cf", "places": "#ece9f3", "personal": "#f0e4ea", "mail": "#e6ecf5", "work": "#eeeeee"}
# relations the program keeps although the database does not enforce them today: (table, column, other table, its column)
KEPT = [("events", "account_id", "accounts", "id"), ("events", "device_id", "devices", "id"), ("events", "doc_id", "documents", "doc_id"), ("renewals", "idx", "events", "idx"),
        ("key_requests", "idx", "events", "idx"), ("key_requests", "doc_id", "documents", "doc_id"), ("web_copies", "idx", "events", "idx"), ("cosignatures", "key_id", "witnesses", "key_id"),
        ("personal_docs", "params_idx", "events", "idx"), ("personal_draws", "receipt", "events", "idx"), ("personal_draws", "key_id", "recipient_keys", "key_id"), ("personal_fits", "idx", "events", "idx"),
        ("personal_fits", "copy", "personal_copies", "id"), ("personal_fits", "draw", "personal_draws", "id"), ("sealed_halves", "request", "key_requests", "idx"), ("sealed_halves", "witness", "witness_boxes", "key_id"),
        ("witness_boxes", "key_id", "witnesses", "key_id"), ("connected_items", "connection", "connections", "id"), ("telemetry", "device_id", "devices", "id")]
# the diagrams: name, title, tables shown with their columns
CORE = "accounts documents events releases findings finding_people cases case_findings objects document_contents algorithms evidence_algorithms renewals renewal_runs verifications heads cosignatures witnesses key_versions"
VIEWS = {"core": ("The evidence core", CORE.split()), "crypto": ("Cryptography, inventory and renewal", (DOMAINS["crypto"][1] + " events objects").split()),
         "people_documents": ("People, documents and access", (DOMAINS["people"][1] + " " + DOMAINS["documents"][1]).split()),
         "places": ("Where copies are looked for, and mail", (DOMAINS["places"][1] + " " + DOMAINS["mail"][1] + " accounts events").split()),
         "personal": ("Personal copies and sealed documents (experimental)", (DOMAINS["personal"][1] + " documents events recipient_keys key_requests").split())}


def read(db) -> dict:
    cols, keys = {}, {}
    for t, c, kind, null in db.execute("SELECT c.table_name, c.column_name, c.data_type, c.is_nullable FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name) "
                                       "WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY c.table_name, c.ordinal_position"):
        cols.setdefault(t, []).append((c, {"timestamp with time zone": "timestamptz", "character varying": "text"}.get(kind, kind), null == "YES"))
    for t, kind, mine, other, theirs in db.execute(
            "SELECT conrelid::regclass::text, contype::text, (SELECT array_agg(attname ORDER BY o) FROM unnest(conkey) WITH ORDINALITY u(n, o) JOIN pg_attribute ON attrelid=conrelid AND attnum=n)::text[], "
            "CASE WHEN confrelid<>0 THEN confrelid::regclass::text END, (SELECT array_agg(attname ORDER BY o) FROM unnest(confkey) WITH ORDINALITY u(n, o) JOIN pg_attribute ON attrelid=confrelid AND attnum=n)::text[] "
            "FROM pg_constraint WHERE contype IN ('p', 'f', 'u') AND connamespace='public'::regnamespace ORDER BY conname"):
        keys.setdefault(t, []).append((kind, mine, other, theirs))
    return {t: (c, keys.get(t, [])) for t, c in cols.items()}


def many(tables, t, columns) -> str:
    """The end of a line at the table that holds the reference: one row at most if its columns are a key of their own, else many."""
    c, keys = tables[t]
    single = any(k in "pu" and set(m) <= set(columns) for k, m, *_ in keys)
    return "teeodot" if single else "crowodot"


def relations(tables):
    for t, (_, keys) in tables.items():
        for kind, mine, other, theirs in keys:
            if kind == "f":
                yield t, mine, other, theirs, True
    for t, c, other, theirs in KEPT:
        yield t, [c], other, [theirs], False


def dot(title: str, tables: dict, built: set, show: list[str], columns: bool) -> str:
    home = {t: d for d, (_, names) in DOMAINS.items() for t in names.split()}
    lines = [f'digraph er {{ graph [rankdir=LR, fontname="Helvetica", fontsize=20, label="{title}", labelloc=t, nodesep={.22 if columns else .3}, ranksep={.9 if columns else .7}, splines={"true" if columns else "polyline"}, pad=.3];',
             ' node [shape=plain, fontname="Helvetica", fontsize=10]; edge [color="#5c6b70", dir=both, arrowsize=.8];']

    def box(t: str) -> str:
        c, keys = tables[t]
        planned, pk = t not in built, {x for k, m, *_ in keys if k == "p" for x in m}
        fk = {x for a, m, *_ in relations(tables) if a == t for x in m}
        head = f'<TR><TD BGCOLOR="{COLOUR[home[t]]}" COLSPAN="2" PORT="_"><B>{t}</B>{" <FONT COLOR=%s>planned</FONT>" % chr(34).join(("", "#a0562c", "")) if planned else ""}</TD></TR>'
        rows = "".join(f'<TR><TD ALIGN="LEFT" PORT="{n}">{"<B><U>%s</U></B>" % n if n in pk else n}{"  →" if n in fk else ""}</TD><TD ALIGN="LEFT" PORT="{n}_"><FONT COLOR="#6b7a7f">{k}{"?" if null else ""}</FONT></TD></TR>' for n, k, null in c) if columns else ""
        return f' {t} [label=<<TABLE BORDER="{2 if planned else 1}" {"STYLE=%s" % chr(34).join(("", "dashed", "")) if planned else ""} COLOR="{"#a0562c" if planned else "#33474d"}" CELLBORDER="0" CELLSPACING="0" CELLPADDING="3" BGCOLOR="white">{head}{rows}</TABLE>>];'
    if columns:
        lines += [box(t) for t in show]
    else:
        for d, (name, names) in DOMAINS.items():
            lines += [f' subgraph cluster_{d} {{ label="{name}"; fontsize=13; color="#b8c4c6"; style=rounded;', *(box(t) for t in names.split()), " }"]
    seen = set()
    for t, mine, other, theirs, enforced in relations(tables):
        if t in show and other in show and (columns or (t, other) not in seen):
            seen.add((t, other))
            a, b = (f":{mine[0]}:w", f":{theirs[0]}_:e") if columns else ("", "")
            optional = any(null for n, _, null in tables[t][0] if n in mine)
            lines.append(f' {other}{b} -> {t}{a} [arrowtail={"teeodot" if optional else "teetee"}, arrowhead={many(tables, t, mine)}{"" if enforced else ", style=dotted"}];')
    return "\n".join([*lines, "}"])


def main() -> int:
    url = sys.argv[1]
    with psycopg.connect(url, autocommit=True) as db:
        if db.execute("SELECT 1 FROM information_schema.tables WHERE table_schema='public'").fetchone():
            sys.exit("give an empty database: this makes tables in it")
        from leaktrace.central import Central
        Central(url).db.conn.close()
        built = set(read(db))
        db.execute((OUT / "schema.sql").read_text(encoding="utf-8"))
        tables = read(db)
    home = [t for _, names in DOMAINS.values() for t in names.split()]
    if sorted(home) != sorted(tables):
        sys.exit(f"DOMAINS and the database differ: {set(home) ^ set(tables)}")
    pictures = {"all": ("LeakTrace: every table", dot(f"LeakTrace: every table ({len(built)} built, {len(tables) - len(built)} planned)", tables, built, home, False))}
    pictures |= {name: (title, dot(title, tables, built, show, True)) for name, (title, show) in VIEWS.items()}
    for name, (_, text) in pictures.items():
        for kind in ("svg",):
            subprocess.run(["dot", f"-T{kind}", "-o", str(OUT / f"er_{name}.{kind}")], input=text, text=True, check=True)
    refs = {}
    for t, mine, other, theirs, enforced in relations(tables):
        refs.setdefault(t, []).append(f"{', '.join(mine)} → {other}" + ("" if enforced else " (kept by the program)"))
    lines = ["# Every table", "", "Written by `scripts/schema_diagram.py` from PostgreSQL's own catalogue. Do not edit by hand.", "",
             f"{len(built)} tables are built and in use, {len(tables) - len(built)} are planned (`schema.sql`). A key is underlined in the diagrams and **bold** here; `?` means it may be empty.", ""]
    for d, (name, names) in DOMAINS.items():
        lines += [f"## {name}", "", "| Table | State | Columns | Refers to |", "|---|---|---|---|"]
        for t in names.split():
            c, keys = tables[t]
            pk = {x for k, m, *_ in keys if k == "p" for x in m}
            lines.append(f"| `{t}` | {'built' if t in built else 'planned'} | {', '.join((f'**{n}**' if n in pk else n) + ('?' if null else '') for n, _, null in c)} | {'<br>'.join(refs.get(t, [])) or '-'} |")
        lines.append("")
    (OUT / "tables.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"{len(tables)} tables, {len(built)} built, {sum(1 for _ in relations(tables))} relations, {sum(e for *_, e in relations(tables))} enforced by the database")
    return 0


if __name__ == "__main__":
    sys.exit(main())
