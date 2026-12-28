ALTER TABLE parents DROP COLUMN totp_secret;

ALTER TABLE children DROP COLUMN birth_year;

ALTER TABLE devices DROP COLUMN last_seen_at;

ALTER TABLE device_status DROP COLUMN used_sec_today;

ALTER TABLE web_sessions DROP COLUMN ip;
