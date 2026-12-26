-- NULL selects permanent manual bans. Existing access_rules retain their expiry.
ALTER TABLE ui_settings ADD COLUMN manual_ban_sec INTEGER CHECK (manual_ban_sec BETWEEN 60 AND 31536000);
ALTER TABLE ui_settings ADD COLUMN login_escalation INTEGER NOT NULL DEFAULT 0 CHECK (login_escalation IN (0,1));
ALTER TABLE ui_settings ADD COLUMN login_multiplier INTEGER NOT NULL DEFAULT 2 CHECK (login_multiplier BETWEEN 2 AND 10);
ALTER TABLE access_rules ADD COLUMN source TEXT NOT NULL DEFAULT 'existing';
ALTER TABLE access_rules ADD COLUMN reason TEXT NOT NULL DEFAULT '';

CREATE TABLE ban_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    scope TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    cidr TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    event_at TEXT NOT NULL
);

CREATE TRIGGER ban_history_budget AFTER INSERT ON ban_history BEGIN
    DELETE FROM ban_history WHERE id <= NEW.id - 4096;
END;

CREATE TRIGGER ban_created AFTER INSERT ON access_rules WHEN NEW.action='ban' BEGIN
    INSERT INTO ban_history(event,scope,scope_key,cidr,source,reason,created_at,expires_at,event_at)
    VALUES ('added',NEW.scope,NEW.scope_key,NEW.cidr,NEW.source,NEW.reason,NEW.created_at,NEW.expires_at,NEW.created_at);
END;
