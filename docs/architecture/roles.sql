-- LeakTrace: the database's users and their rights (docs/architecture/3_IMPLEMENTATION_SPEC.md, section 2). PROPOSAL, run once after schema.sql.
-- They stop a stolen password of the program from rewriting the log. They do not stop the database's administrator.
CREATE ROLE lt_app NOLOGIN; CREATE ROLE lt_read NOLOGIN;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lt_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO lt_app;
REVOKE UPDATE, DELETE, TRUNCATE ON events, heads, cosignatures, witnesses, schema_migrations FROM lt_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO lt_read;
REVOKE SELECT ON user_tokens, logins, mailboxes, files, objects, mails, mail_files, connections FROM lt_read;
CREATE FUNCTION empty_entry(which BIGINT, leaf BYTEA) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS
$$ UPDATE events SET account_id = NULL, device_id = NULL, doc_id = NULL, detail = '{}', salt = NULL, erased = 1, entry = COALESCE(leaf, entry) WHERE idx = which $$;
REVOKE EXECUTE ON FUNCTION empty_entry(BIGINT, BYTEA) FROM PUBLIC; GRANT EXECUTE ON FUNCTION empty_entry(BIGINT, BYTEA) TO lt_app;
