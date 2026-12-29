CREATE TABLE chores (
    id INTEGER NOT NULL,
    child_id INTEGER NOT NULL,
    title_enc TEXT NOT NULL,
    minutes INTEGER NOT NULL,
    created_at DATETIME NOT NULL,
    done_at DATETIME,
    PRIMARY KEY (id),
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE INDEX ix_chores_child_id ON chores (child_id);
